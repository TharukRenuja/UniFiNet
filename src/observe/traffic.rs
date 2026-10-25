//! Explicit native traffic collection, separate from accounting, storage and IPC authorization.
#![allow(non_snake_case, non_camel_case_types)]
use super::accounting::{counterSample, measurementContext};
use std::{fmt, fs::File, io};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct observationLosses {
    pub missedCounterUpdates: u64,
    pub missedOwners: u64,
    pub missedPeers: u64,
    pub unsupportedTuples: u64,
    pub missedTuples: u64,
}
/// Cumulative provider-native loss counters; units must not be added across fields/providers.
/// This is separate from per-query truncation and does not imply complete coverage.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum providerLosses {
    linuxCgroup(observationLosses),
    /// Native session losses plus consumer-run decode counts; system-session integration is pending.
    windowsEtw {
        eventsLost: u64,
        logBuffersLost: u64,
        realTimeBuffersLost: u64,
        unsupportedEvents: u64,
        decodeFailures: u64,
    },
}
#[derive(Clone)]
pub struct trafficSnapshot {
    pub context: measurementContext,
    pub records: Vec<counterSample>,
    pub losses: observationLosses,
    pub truncated: bool,
}
/// Provider evidence, not lifetime or exclusive ownership.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum trafficIdentity {
    unknown,
    shared,
    /// Native request PID only; no process-instance or start-time evidence.
    processIdOnly {
        processId: u32,
    },
    /// Synchronous socket-operation PID/start evidence in the snapshot time basis.
    operation {
        processId: u32,
        processStart: u64,
    },
}
#[derive(Clone, PartialEq, Eq)]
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

/// Preserve source measurement semantics rather than interpreting cumulative counts as deltas.
#[derive(Clone)]
#[non_exhaustive]
pub enum flowReadout {
    cumulative(flowSnapshot),
    eventWindow {
        window: super::window::flowWindowBatch,
        /// None means no joined provider-loss report is available, never zero loss.
        losses: Option<providerLosses>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum peerOperation {
    connectAttempt,
    sendRequest,
}
#[derive(Clone, PartialEq, Eq)]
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

// Omit identifying metadata from Debug; explicit public-field access remains sensitive.
impl fmt::Debug for trafficIdentity {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str(match self {
            Self::unknown => "unknown",
            Self::shared => "shared",
            Self::processIdOnly { .. } => "processIdOnly { identity: <redacted> }",
            Self::operation { .. } => "operation { identity: <redacted> }",
        })
    }
}
impl fmt::Debug for flowSample {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("flowSample")
            .field("family", &self.family)
            .field("protocol", &self.protocol)
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}
impl fmt::Debug for requestedPeerSample {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("requestedPeerSample")
            .field("family", &self.family)
            .field("protocol", &self.protocol)
            .field("operation", &self.operation)
            .finish_non_exhaustive()
    }
}

pub struct trafficSession {
    #[cfg(target_os = "linux")]
    native: crate::platform::linux::observe::session,
}
/// Explicit collection boundary; unsupported scopes are never broadened or substituted.
#[non_exhaustive]
pub enum observationScope<'scope> {
    /// A caller-opened cgroup v2 directory, supported only by the Linux adapter.
    linuxCgroup(&'scope File),
    /// System-wide native observation. No provider implements this scope yet.
    system,
}
/// Compatibility entrypoint for explicit Linux cgroup observation.
/// Caller owns privileged-host authorization; no elevation, arbitrary object path or persistence.
pub fn openObservation(scope: &File) -> io::Result<trafficSession> {
    openScopedObservation(observationScope::linuxCgroup(scope))
}
/// Opens exactly the requested scope. No automatic elevation or fallback to wider collection.
/// Linux cgroup collection loads the embedded asset and attaches eight hooks.
pub fn openScopedObservation(scope: observationScope<'_>) -> io::Result<trafficSession> {
    match scope {
        observationScope::linuxCgroup(scope) => {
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
        observationScope::system => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "System-wide native traffic observation is unavailable",
        )),
    }
}
impl trafficSession {
    /// Reads native loss counters independently of record iteration. Reads are non-atomic;
    /// compare only within the same owned collection session, without resetting counters.
    pub fn readLosses(&self) -> io::Result<providerLosses> {
        #[cfg(target_os = "linux")]
        {
            self.native.losses().map(providerLosses::linuxCgroup)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Native observation losses are unavailable",
            ))
        }
    }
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
    /// Reads typed flow data. Current Linux sessions return cumulative snapshots;
    /// other session providers remain Unsupported until their integration is implemented.
    /// Existing bounds/native errors and per-record sample-index behavior are preserved.
    pub fn readFlowData(&self, sampleIndex: u64, limit: usize) -> io::Result<flowReadout> {
        self.readFlows(sampleIndex, limit)
            .map(flowReadout::cumulative)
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

#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn pidOnlyEvidenceIsDistinctAndDebugRedacted() {
        let evidence = trafficIdentity::processIdOnly { processId: 456789 };
        assert!(matches!(
            evidence,
            trafficIdentity::processIdOnly { processId: 456789 }
        ));
        assert_ne!(evidence, trafficIdentity::unknown);
        assert_ne!(
            evidence,
            trafficIdentity::operation {
                processId: 456789,
                processStart: 0
            }
        );
        assert!(!format!("{evidence:?}").contains("456789"));
    }
    #[test]
    fn debugOmitsTrafficIdentifiersButRawFieldsRemainAvailable() {
        let localEndpoint = crate::system::socketEndpoint {
            address: "198.51.100.23".parse().unwrap(),
            port: 54321,
            scopeId: None,
        };
        let remoteEndpoint = crate::system::socketEndpoint {
            address: "203.0.113.77".parse().unwrap(),
            port: 443,
            scopeId: None,
        };
        let identity = trafficIdentity::operation {
            processId: 456789,
            processStart: 918273645,
        };
        let flow = flowSample {
            sampleIndex: 839271645,
            nativeSocketCookie: Some(729381746),
            family: crate::system::addressFamily::ipv4,
            protocol: crate::system::socketProtocol::tcp,
            localEndpoint,
            remoteEndpoint: remoteEndpoint.clone(),
            sentBytes: 100,
            receivedBytes: 200,
            identity,
        };
        let peer = requestedPeerSample {
            sampleIndex: flow.sampleIndex,
            nativeSocketCookie: flow.nativeSocketCookie,
            family: flow.family,
            protocol: Some(flow.protocol),
            nativeProtocol: Some(6),
            destinationAddress: remoteEndpoint.address,
            destinationPort: Some(54321),
            scopeId: None,
            operation: peerOperation::connectAttempt,
            requestCount: 123456789,
        };
        let snapshot = requestedPeerSnapshot {
            provider: "fixture",
            records: vec![peer.clone()],
            truncated: false,
            losses: observationLosses {
                missedCounterUpdates: 0,
                missedOwners: 0,
                missedPeers: 0,
                unsupportedTuples: 0,
                missedTuples: 0,
            },
        };
        for output in [
            format!("{flow:?}"),
            format!("{peer:?}"),
            format!("{:?}", flow.identity),
            format!("{snapshot:?}"),
        ] {
            for secret in [
                "198.51.100.23",
                "203.0.113.77",
                "54321",
                "456789",
                "918273645",
                "839271645",
                "729381746",
                "123456789",
            ] {
                assert!(!output.contains(secret), "Debug exposed {secret}: {output}");
            }
        }
        assert_eq!(flow.remoteEndpoint.address, peer.destinationAddress);
        assert_eq!(peer.destinationPort, Some(54321));
        assert_eq!(
            flow.identity,
            trafficIdentity::operation {
                processId: 456789,
                processStart: 918273645
            }
        );
        assert_eq!(format!("{:?}", trafficIdentity::unknown), "unknown");
        assert_eq!(format!("{:?}", trafficIdentity::shared), "shared");
    }
}

/// One decoded event delta, not a cumulative snapshot or established connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct decodedFlowEvent {
    pub flow: flowSample,
    pub byteBasis: &'static str,
}
#[cfg(windows)]
pub use crate::platform::windows::observe::{
    decodeWindowsFlowEvent, decodeWindowsTcpEvent, decodeWindowsUdpEvent,
};
#[cfg(windows)]
pub use windows_sys::Win32::System::Diagnostics::Etw::EVENT_RECORD as nativeWindowsEvent;

#[cfg(windows)]
pub use crate::platform::windows::trace::{
    startWindowsTrace, windowsTraceController, windowsTraceStatus,
};

#[cfg(windows)]
pub use crate::platform::windows::consumer::{
    openWindowsTraceConsumer, windowsDecodeCounts, windowsTraceCancellation, windowsTraceClose,
    windowsTraceCompletion, windowsTraceConsumer, windowsTracePhase,
};

#[cfg(windows)]
pub use crate::platform::windows::window::{openWindowsFlowConsumer, windowsFlowReader};
