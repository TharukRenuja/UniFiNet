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
/// Synchronous socket-operation evidence, not lifetime or exclusive ownership.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum trafficIdentity {
    unknown,
    shared,
    operation { processId: u32, processStart: u64 },
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct flowSample {
    pub sampleIndex: u64,
    /// Provider-scoped evidence; future providers may not supply a socket cookie.
    pub nativeSocketCookie: Option<u64>,
    pub family: crate::system::addressFamily,
    pub protocol: crate::system::socketProtocol,
    pub localEndpoint: crate::system::socketEndpoint,
    pub remoteEndpoint: crate::system::socketEndpoint,
    pub sentBytes: u64,
    pub receivedBytes: u64,
    /// processStart uses context.processTimeBasis; no implicit nanosecond conversion.
    pub identity: trafficIdentity,
}
#[derive(Clone)]
pub struct flowSnapshot {
    pub context: measurementContext,
    pub records: Vec<flowSample>,
    pub losses: observationLosses,
    pub truncated: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum peerOperation {
    connectAttempt,
    sendRequest,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct requestedPeerSample {
    pub sampleIndex: u64,
    pub nativeSocketCookie: Option<u64>,
    pub family: crate::system::addressFamily,
    pub protocol: Option<crate::system::socketProtocol>,
    pub nativeProtocol: Option<u32>,
    pub destinationAddress: std::net::IpAddr,
    /// Only interpreted as a transport port for known TCP/UDP protocol numbers.
    pub destinationPort: Option<u16>,
    pub scopeId: Option<u32>,
    pub operation: peerOperation,
    /// Hook observations, not successful connections or a complete application send count.
    pub requestCount: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct requestedPeerSnapshot {
    pub provider: &'static str,
    pub records: Vec<requestedPeerSample>,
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
    /// Per-tuple cumulative counts, distinct from socket totals; no established-state proof.
    pub fn readFlows(&self, sampleIndex: u64, limit: usize) -> io::Result<flowSnapshot> {
        if limit == 0 || limit > 16384 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Flow query requires 1..=16384 records",
            ));
        }
        #[cfg(target_os = "linux")]
        {
            self.native.readFlows(sampleIndex, limit)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = sampleIndex;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Native flow sampling is unavailable",
            ))
        }
    }
    /// Requested destinations only; does not establish success, byte transfer or per-request actor.
    pub fn readRequestedPeers(
        &self,
        sampleIndex: u64,
        limit: usize,
    ) -> io::Result<requestedPeerSnapshot> {
        if limit == 0 || limit > 16384 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Requested-peer query requires 1..=16384 records",
            ));
        }
        #[cfg(target_os = "linux")]
        {
            self.native.readRequestedPeers(sampleIndex, limit)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = sampleIndex;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Native requested-peer sampling is unavailable",
            ))
        }
    }
}
