//! Explicit native traffic collection, separate from accounting, storage and IPC authorization.
#![allow(non_snake_case, non_camel_case_types)]
use super::measurement::{counterSample, measurementContext};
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
    /// Local queue drops; None means native report losses are unknown, never zero.
    macosFilter {
        droppedReports: u64,
        nativeReportsLost: Option<u64>,
    },
    /// Last received provider counters plus locally unsuccessful submitted requests. Before the
    /// first page the provider counters/revision are unknown; failedRequests is not lost reports.
    #[cfg(all(feature = "macosFilter", feature = "macosXpc"))]
    macosRemoteFilter {
        droppedReports: Option<u64>,
        nativeReportsLost: Option<u64>,
        grantRevision: Option<u64>,
        failedRequests: u64,
    },
    /// Native session losses plus consumer-run decode counts; measurement intervals may differ.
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
    /// Raw reports acquired in-provider, not deltas or proven cumulative totals.
    #[cfg(feature = "macosFilter")]
    macosReports {
        reports: Vec<super::reports::macosFlowReport>,
        losses: providerLosses,
    },
    /// Remote raw page, preserving its grant revision and provider-loss metadata.
    #[cfg(all(feature = "macosFilter", feature = "macosXpc"))]
    macosRemoteReports {
        page: super::reports::macosReportPage,
    },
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
    #[cfg(all(target_os = "macos", feature = "macosFilter"))]
    native: crate::platform::macos::stream::session,
    #[cfg(target_os = "linux")]
    native: crate::platform::linux::observe::session,
    #[cfg(windows)]
    native: crate::platform::windows::stream::session,
}
/// Explicit collection boundary; unsupported scopes are never broadened or substituted.
#[non_exhaustive]
pub enum observationScope<'scope> {
    /// A caller-opened cgroup v2 directory, supported only by the Linux adapter.
    linuxCgroup(&'scope File),
    /// Close reports inside this process's registered macOS filter provider, not all OS traffic.
    #[cfg(feature = "macosFilter")]
    macosProvider { capacity: usize },
    /// Explicit native periodic reports plus closes, inside the registered macOS provider only.
    #[cfg(feature = "macosFilter")]
    macosPeriodicReports {
        capacity: usize,
        frequency: super::reports::macosReportFrequency,
    },
    /// Explicit signed macOS report service. No filter installation/enabling or reader grant.
    /// Connecting may start an already registered peer through native launchd policy.
    #[cfg(all(feature = "macosFilter", feature = "macosXpc"))]
    macosService {
        service: &'scope str,
        namespace: crate::protocols::xpc::macosXpcScope,
        peer: &'scope crate::protocols::xpc::macosXpcIdentity,
        timeout: std::time::Duration,
    },
    /// System-wide observation; Windows requires the explicit stream/processor factory.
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
        #[cfg(feature = "macosFilter")]
        observationScope::macosProvider { capacity } => openMacosReports(capacity, None),
        #[cfg(feature = "macosFilter")]
        observationScope::macosPeriodicReports {
            capacity,
            frequency,
        } => openMacosReports(capacity, Some(frequency)),
        #[cfg(all(feature = "macosFilter", feature = "macosXpc"))]
        observationScope::macosService {
            service,
            namespace,
            peer,
            timeout,
        } => {
            #[cfg(target_os = "macos")]
            {
                Ok(trafficSession {
                    native: crate::platform::macos::stream::openService(
                        service, namespace, peer, timeout,
                    )?,
                })
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = (service, namespace, peer, timeout);
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "macOS remote reports are unavailable on this OS",
                ))
            }
        }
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
#[cfg(feature = "macosFilter")]
fn openMacosReports(
    capacity: usize,
    frequency: Option<super::reports::macosReportFrequency>,
) -> io::Result<trafficSession> {
    #[cfg(target_os = "macos")]
    {
        Ok(trafficSession {
            native: crate::platform::macos::stream::open(capacity, frequency)?,
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (capacity, frequency);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "macOS provider reports are unavailable on this OS",
        ))
    }
}
/// Explicit processing side of a stream. Create and run it on the host's chosen thread.
/// No background runtime is started. Windows processing is blocking and requires supervision.
pub struct trafficProcessor {
    #[cfg(windows)]
    native: crate::platform::windows::consumer::windowsTraceConsumer,
    #[cfg(not(windows))]
    unavailable: std::convert::Infallible,
}
impl trafficProcessor {
    pub fn process(self) -> io::Result<()> {
        #[cfg(windows)]
        {
            let mut native = self.native;
            native.process().map(|_| ())
        }
        #[cfg(not(windows))]
        {
            match self.unavailable {}
        }
    }
}
/// Open the exact scope and return its query session plus an optional caller-run processor.
/// Linux cgroups and local/remote macOS reports need no processor; Windows system observation
/// requires running Some(processor). macOS scopes do not activate a filter. Remote reads are
/// nonblocking; WouldBlock means awaiting a reply or the safe request interval, not empty data.
/// To use a worker, create/process there and send the query session to the host. No elevation,
/// library-created worker, automatic reconnect or fallback to a broader scope is performed.
pub fn openObservationStream(
    scope: observationScope<'_>,
) -> io::Result<(trafficSession, Option<trafficProcessor>)> {
    #[cfg(windows)]
    if matches!(scope, observationScope::system) {
        let (native, processor) = crate::platform::windows::stream::open()?;
        return Ok((
            trafficSession { native },
            Some(trafficProcessor { native: processor }),
        ));
    }
    openScopedObservation(scope).map(|session| (session, None))
}
impl trafficSession {
    /// Reads native loss counters independently of record iteration. Reads are non-atomic;
    /// compare only within the same owned collection session, without resetting counters.
    pub fn readLosses(&self) -> io::Result<providerLosses> {
        #[cfg(target_os = "linux")]
        {
            self.native.losses().map(providerLosses::linuxCgroup)
        }
        #[cfg(windows)]
        {
            self.native.losses()
        }
        #[cfg(all(target_os = "macos", feature = "macosFilter"))]
        {
            self.native.losses()
        }
        #[cfg(not(any(
            target_os = "linux",
            windows,
            all(target_os = "macos", feature = "macosFilter")
        )))]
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
    /// Linux returns cumulative samples; Windows drains event deltas; macOS drains raw provider
    /// reports with unqualified count semantics. sampleIndex is unused for report/event streams.
    /// None of these modes implies complete coverage; pages and loss reads are non-atomic.
    pub fn readFlowData(&self, sampleIndex: u64, limit: usize) -> io::Result<flowReadout> {
        if !(1..=16384).contains(&limit) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Flow query requires 1..=16384 records",
            ));
        }
        #[cfg(windows)]
        {
            let _ = sampleIndex;
            self.native.readFlowData(limit)
        }
        #[cfg(all(target_os = "macos", feature = "macosFilter"))]
        {
            let _ = sampleIndex;
            self.native.readFlowData(limit)
        }
        #[cfg(not(any(windows, all(target_os = "macos", feature = "macosFilter"))))]
        {
            self.readFlows(sampleIndex, limit)
                .map(flowReadout::cumulative)
        }
    }
    /// Request the caller-run processor to stop; acknowledgement is not quiescence or source
    /// cleanup. Join/supervise processing, read final data, then close or drop the query session.
    pub fn stopProcessing(&self) -> io::Result<()> {
        #[cfg(windows)]
        {
            self.native.stopProcessing()
        }
        #[cfg(not(windows))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "This provider has no caller-run processor; drop the session to detach",
            ))
        }
    }
    /// Consume query ownership. Windows attempts delivery close and native controller stop,
    /// returning the first error; Linux releases its owned handles through RAII.
    /// This does not join a processor or prove native callback/crash cleanup quiescence.
    pub fn close(self) -> io::Result<()> {
        #[cfg(windows)]
        {
            self.native.close()
        }
        #[cfg(not(windows))]
        {
            drop(self);
            Ok(())
        }
    }
    /// Consume ownership and preserve available native stop-time losses. Windows combines
    /// source-stop counters with a decoder snapshot; join processing first for final decoding.
    /// macOS returns observed provider counters; remote sessions also count abandoned pending
    /// reads. No native quiescence/final delivery is proven, and pre-first-page losses stay unknown.
    /// Linux returns None, not a fabricated final counter report. Cleanup errors remain errors.
    pub fn closeWithLosses(self) -> io::Result<Option<providerLosses>> {
        #[cfg(windows)]
        {
            self.native.closeWithLosses()
        }
        #[cfg(all(target_os = "macos", feature = "macosFilter"))]
        {
            self.native.closeWithLosses().map(Some)
        }
        #[cfg(not(any(windows, all(target_os = "macos", feature = "macosFilter"))))]
        {
            drop(self);
            Ok(None)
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
