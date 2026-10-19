//! Raw cumulative native interface counters, not per-process usage or application payload.
#![allow(non_snake_case, non_camel_case_types)]
use super::timeout::remaining;
use std::{
    io,
    time::{Duration, Instant},
};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct interfaceCounters {
    /// Transient native index; it can be reused after interface removal.
    pub interfaceIndex: u32,
    pub nativeInterfaceId: Option<u64>,
    pub receivedBytes: Option<u64>,
    pub sentBytes: Option<u64>,
    pub receivedErrors: Option<u64>,
    pub sentErrors: Option<u64>,
    pub receivedDrops: Option<u64>,
    pub sentDrops: Option<u64>,
    pub counterBits: Option<u8>,
    pub measurementBasis: &'static str,
}
#[derive(Clone, Debug)]
pub struct interfaceCounterSnapshot {
    pub provider: &'static str,
    pub records: Vec<interfaceCounters>,
    pub truncated: bool,
    /// Local monotonic query envelope, not simultaneous hardware sample timestamps.
    pub queryStarted: Instant,
    pub queryFinished: Instant,
}
/// Reads native cumulative counters without background work, probes or persistence.
/// Missing counters stay None; no deltas, rates, reset epochs or process ownership are inferred.
/// Native work is blocking and may finish late; use a worker thread.
pub fn listInterfaceCounters(
    timeout: Duration,
    maxRecords: usize,
) -> io::Result<interfaceCounterSnapshot> {
    let queryStarted = Instant::now();
    if timeout.is_zero() || maxRecords == 0 || maxRecords > 16384 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Counter query needs a nonzero timeout and 1..=16384 record limit",
        ));
    }
    let deadline = queryStarted.checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Counter deadline is not representable",
        )
    })?;
    remaining(deadline)?;
    #[cfg(target_os = "linux")]
    let (provider, records, truncated) =
        crate::platform::linux::listInterfaceCounters(deadline, maxRecords)?;
    #[cfg(target_os = "windows")]
    let (provider, records, truncated) =
        crate::platform::windows::listInterfaceCounters(deadline, maxRecords)?;
    #[cfg(target_os = "macos")]
    let (provider, records, truncated) =
        crate::platform::macos::listInterfaceCounters(deadline, maxRecords)?;
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    return Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Interface counter backend is unavailable for this OS",
    ));
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    {
        let mut seen = std::collections::BTreeSet::new();
        if records
            .iter()
            .any(|record| !seen.insert(record.interfaceIndex))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Duplicate native interface counter row",
            ));
        }
        remaining(deadline)?;
        Ok(interfaceCounterSnapshot {
            provider,
            records,
            truncated,
            queryStarted,
            queryFinished: Instant::now(),
        })
    }
}

/// Difference between two counters within a caller-confirmed interface/counter epoch.
#[derive(Clone, Debug, PartialEq)]
pub enum counterChange {
    unavailable,
    /// Could be reset, wrap or discontinuity. No modulo arithmetic is inferred.
    decreased,
    available {
        delta: u64,
        perSecond: f64,
    },
}
#[derive(Clone, Debug, PartialEq)]
pub struct interfaceCounterChange {
    pub interfaceIndex: u32,
    /// Difference between query completion times, not native hardware sample timestamps.
    pub elapsed: Duration,
    pub previousQueryDuration: Duration,
    pub currentQueryDuration: Duration,
    pub receivedBytes: counterChange,
    pub sentBytes: counterChange,
    pub receivedErrors: counterChange,
    pub sentErrors: counterChange,
    pub receivedDrops: counterChange,
    pub sentDrops: counterChange,
}
/// Calculates query-timed rates for one interface; performs no native I/O or background work.
/// The caller must confirm the same machine, namespace, interface lifetime and counter epoch.
/// An index or native ID match alone cannot prove that continuity. Unknown continuity is rejected.
/// Native caching, scheduling and query duration make perSecond an estimate, not a hardware bound.
/// Missing rows return NotFound, including truncated snapshots; absence does not prove removal.
/// Decreases stay explicit, while an undetected reset to a higher value cannot be identified here.
pub fn compareInterfaceCounters(
    previous: &interfaceCounterSnapshot,
    current: &interfaceCounterSnapshot,
    interfaceIndex: u32,
    sameCounterEpoch: bool,
) -> io::Result<interfaceCounterChange> {
    if !sameCounterEpoch
        || previous.queryStarted > previous.queryFinished
        || current.queryStarted > current.queryFinished
        || current.queryStarted < previous.queryFinished
        || current.queryFinished <= previous.queryFinished
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Counter comparison requires confirmed continuity and ordered non-overlapping query envelopes",
        ));
    }
    fn find(snapshot: &interfaceCounterSnapshot, index: u32) -> io::Result<&interfaceCounters> {
        if snapshot.records.len() > 16384 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Counter snapshot exceeds record bound",
            ));
        }
        let mut matches = snapshot
            .records
            .iter()
            .filter(|row| row.interfaceIndex == index);
        let row = matches.next().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "Interface absent from snapshot; truncation or removal is not inferred",
            )
        })?;
        if matches.next().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Ambiguous interface counter rows",
            ));
        }
        Ok(row)
    }
    let before = find(previous, interfaceIndex)?;
    let after = find(current, interfaceIndex)?;
    if previous.provider != current.provider
        || before.measurementBasis != after.measurementBasis
        || before.counterBits != after.counterBits
        || before.nativeInterfaceId != after.nativeInterfaceId
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Interface counter source or identity changed",
        ));
    }
    if ![None, Some(32), Some(64)].contains(&before.counterBits) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Unsupported native counter width",
        ));
    }
    let elapsed = current.queryFinished.duration_since(previous.queryFinished);
    let counterBits = before.counterBits;
    let change = |before: Option<u64>, after: Option<u64>| -> io::Result<counterChange> {
        if before
            .into_iter()
            .chain(after)
            .any(|value| counterBits == Some(32) && value > u32::MAX as u64)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Counter exceeds native width",
            ));
        }
        Ok(match (before, after) {
            (Some(before), Some(after)) => match after.checked_sub(before) {
                Some(delta) => counterChange::available {
                    delta,
                    perSecond: delta as f64 / elapsed.as_secs_f64(),
                },
                None => counterChange::decreased,
            },
            _ => counterChange::unavailable,
        })
    };
    Ok(interfaceCounterChange {
        interfaceIndex,
        elapsed,
        previousQueryDuration: previous.queryFinished.duration_since(previous.queryStarted),
        currentQueryDuration: current.queryFinished.duration_since(current.queryStarted),
        receivedBytes: change(before.receivedBytes, after.receivedBytes)?,
        sentBytes: change(before.sentBytes, after.sentBytes)?,
        receivedErrors: change(before.receivedErrors, after.receivedErrors)?,
        sentErrors: change(before.sentErrors, after.sentErrors)?,
        receivedDrops: change(before.receivedDrops, after.receivedDrops)?,
        sentDrops: change(before.sentDrops, after.sentDrops)?,
    })
}
