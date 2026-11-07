#![allow(non_camel_case_types, non_snake_case)]
use super::{executionSnapshot, io};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

/// Permanent invalidation latch for one observed native identity/count/acquisition.
/// An unchanged observation is not authorization, scope continuity, image trust or enforcement.
pub struct executionGuard {
    epoch: Arc<AtomicBool>,
    processId: u32,
    processStartedNs: u64,
    executions: u64,
    queryFinishedAt: Instant,
    retired: bool,
}
fn generation(
    snapshot: &executionSnapshot,
    processId: u32,
    processStartedNs: u64,
) -> io::Result<u64> {
    if !snapshot.epoch.load(Ordering::Acquire) {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "Exec observation is closed",
        ));
    }
    if snapshot.truncated
        || snapshot.faults.scopeCheckFailed
        || snapshot.faults.identityReadFailed
        || snapshot.faults.updateFailed
    {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "Exec coverage is incomplete",
        ));
    }
    if snapshot.queryStartedAt > snapshot.queryFinishedAt || snapshot.records.len() > 16384 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid exec query envelope",
        ));
    }
    let mut matches = snapshot.records.iter().filter(|record| {
        record.processId == processId && record.processStartedNs == processStartedNs
    });
    let sample = matches
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Exec identity was not observed"))?;
    if matches.next().is_some() || sample.executions == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Exec identity is ambiguous or invalid",
        ));
    }
    Ok(sample.executions)
}
impl executionSnapshot {
    /// Baselines a positive observed count; no pre-attach history or image binding is inferred.
    /// Host must independently retain/validate image and scope membership, and invalidate on
    /// exit, unknown membership, source close/loss or any other missing lifecycle evidence.
    pub fn guard(&self, processId: u32, processStartedNs: u64) -> io::Result<executionGuard> {
        if processId == 0 || processStartedNs == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(executionGuard {
            epoch: self.epoch.clone(),
            processId,
            processStartedNs,
            executions: generation(self, processId, processStartedNs)?,
            queryFinishedAt: self.queryFinishedAt,
            retired: false,
        })
    }
}
impl executionGuard {
    /// True is permanent; a fresh approval needs a fresh baseline and guard.
    pub fn isRetired(&self) -> bool {
        self.retired || !self.epoch.load(Ordering::Acquire)
    }
    pub fn invalidate(&mut self) {
        self.retired = true;
    }
    /// Retires on count change/decrease, acquisition change, missing identity, diagnostics,
    /// truncation, read failure or non-increasing/overlapping query intervals. Native read
    /// errors are returned unchanged after latching retirement. Cached queries are rejected.
    /// False means only that this ordered sample supplied no invalidation evidence.
    pub fn retireIfChanged(
        &mut self,
        snapshot: io::Result<&executionSnapshot>,
    ) -> io::Result<bool> {
        let result = (|| {
            let snapshot = snapshot?;
            if self.retired {
                return Ok(true);
            }
            if !Arc::ptr_eq(&self.epoch, &snapshot.epoch)
                || snapshot.queryStartedAt <= self.queryFinishedAt
            {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Exec acquisition/query continuity changed",
                ));
            }
            let count = generation(snapshot, self.processId, self.processStartedNs)?;
            self.queryFinishedAt = snapshot.queryFinishedAt;
            Ok(count != self.executions)
        })();
        if !matches!(result, Ok(false)) {
            self.retired = true;
        }
        result
    }
}
