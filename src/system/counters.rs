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
