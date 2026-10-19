//! Explicit native traffic collection, separate from accounting, storage and IPC authorization.
#![allow(non_snake_case, non_camel_case_types)]
use super::accounting::{counterSample, measurementContext};
use std::{fs::File, io};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct observationLosses {
    pub missedCounterUpdates: u64,
    pub missedOwners: u64,
    pub missedPeers: u64,
    pub unsupportedTuples: u64,
    pub missedTuples: u64,
}
#[derive(Clone)]
pub struct trafficSnapshot {
    pub context: measurementContext,
    pub records: Vec<counterSample>,
    pub losses: observationLosses,
    pub truncated: bool,
}
pub struct trafficSession {
    #[cfg(target_os = "linux")]
    native: crate::platform::linux::observe::session,
}
/// Loads the embedded observation asset and attaches eight hooks to an explicit cgroup v2 scope.
/// Caller owns privileged-host authorization; no elevation, arbitrary object path or persistence.
pub fn openObservation(scope: &File) -> io::Result<trafficSession> {
    #[cfg(target_os = "linux")]
    {
        Ok(trafficSession {
            native: crate::platform::linux::observe::open(scope)?,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = scope;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Native traffic observation is unavailable on this OS",
        ))
    }
}
impl trafficSession {
    /// Non-atomic cumulative map reads; no complete event history or collection-wide timestamp.
    pub fn readCounters(&self, sampleIndex: u64, limit: usize) -> io::Result<trafficSnapshot> {
        if limit == 0 || limit > 16384 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Observation requires 1..=16384 records",
            ));
        }
        #[cfg(target_os = "linux")]
        {
            self.native.readCounters(sampleIndex, limit)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = sampleIndex;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Native observation sampling is unavailable",
            ))
        }
    }
}
