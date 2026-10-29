//! Raw macOS filter reports. Counts are neither normalized deltas nor proven cumulative totals.
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    collections::VecDeque,
    fmt, io,
    net::SocketAddr,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};
/// Apple's nominal cadence, not a deadline or a count-interval guarantee.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum macosReportFrequency {
    low,
    medium,
    high,
}
impl macosReportFrequency {
    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn nativeValue(self) -> isize {
        match self {
            Self::low => 1,
            Self::medium => 2,
            Self::high => 3,
        }
    }
}
/// PID/version evidence extracted by native libbsm accessors; not a retained process handle.
#[derive(Clone, PartialEq, Eq)]
pub struct macosAuditProcess {
    pub processId: u32,
    /// Raw native PID version, not start time, executable identity or a global identifier.
    pub processVersion: i32,
}
impl fmt::Debug for macosAuditProcess {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("macosAuditProcess")
            .finish_non_exhaustive()
    }
}
/// Responsible app and creating process may differ for connections opened by system brokers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct macosFlowProcesses {
    pub sourceApp: Option<macosAuditProcess>,
    pub sourceProcess: Option<macosAuditProcess>,
}
/// Read native flow audit evidence during a provider callback, without retaining tokens/flow.
/// Missing properties/tokens remain None; malformed native data fails. No authorization,
/// live-process/executable validation or automatic accounting/report-wire join is performed.
#[cfg(target_os = "macos")]
pub fn getMacosFlowProcesses(
    flow: &objc2_network_extension::NEFilterFlow,
) -> io::Result<macosFlowProcesses> {
    crate::platform::macos::reports::flowProcesses(flow)
}

/// Native codes and optional evidence; no inferred PID, process lifetime or payload.
#[derive(Clone)]
#[non_exhaustive]
pub struct macosFlowReport {
    /// None means collection was not requested; Some can contain unknown native roles.
    pub processes: Option<macosFlowProcesses>,
    pub event: isize,
    pub action: isize,
    pub flowId: Option<String>,
    pub appIdentifier: Option<String>,
    pub direction: Option<isize>,
    pub socketFamily: Option<i32>,
    pub socketType: Option<i32>,
    pub socketProtocol: Option<i32>,
    pub localEndpoint: Option<SocketAddr>,
    pub remoteEndpoint: Option<SocketAddr>,
    /// Raw NEFilterReport counts, present only for closed/statistics events (3/4).
    pub nativeByteCounts: Option<(u64, u64)>,
}
impl fmt::Debug for macosFlowReport {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("macosFlowReport")
            .field("event", &self.event)
            .field("action", &self.action)
            .finish_non_exhaustive()
    }
}
/// Maximum version1/version2 page size; encoding is neither encryption nor peer authentication.
#[allow(non_upper_case_globals)]
pub const maxMacosReportBytes: usize = 828448;
/// Maximum records in one report page.
#[allow(non_upper_case_globals)]
pub const maxMacosReportRecords: usize = 256;
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct macosReportPage {
    pub grantRevision: u64,
    pub reports: Vec<macosFlowReport>,
    pub droppedReports: u64,
    /// None is unknown native loss, not zero.
    pub nativeReportsLost: Option<u64>,
}
#[path = "codec.rs"]
mod codec;
/// One process-local subscription. Dropping its last handle detaches future reporting requests.
/// Existing flows may still emit reports; these are discarded after detachment.
pub struct macosFilterReports {
    queue: Mutex<VecDeque<macosFlowReport>>,
    capacity: usize,
    frequency: Option<macosReportFrequency>,
    dropped: AtomicU64,
    captureProcesses: AtomicBool,
}
impl macosFilterReports {
    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn new(
        capacity: usize,
        frequency: Option<macosReportFrequency>,
    ) -> io::Result<Self> {
        if !(1..=16_384).contains(&capacity) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Report capacity must be 1..16384",
            ));
        }
        Ok(Self {
            queue: Mutex::new(VecDeque::with_capacity(capacity)),
            capacity,
            frequency,
            dropped: AtomicU64::new(0),
            captureProcesses: AtomicBool::new(false),
        })
    }
    /// One-way opt-in for process evidence in future callbacks. Already queued/in-flight
    /// reports may lack it. Pages containing evidence use wire version2; old peers reject it.
    /// Does not enable a provider, grant access or retrospectively attribute old reports.
    pub fn enableProcessEvidence(&self) {
        self.captureProcesses.store(true, Ordering::Release);
    }
    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn capturesProcesses(&self) -> bool {
        self.captureProcesses.load(Ordering::Acquire)
    }
    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn push(&self, report: macosFlowReport) {
        if let Ok(mut queue) = self.queue.try_lock() {
            if queue.len() < self.capacity {
                queue.push_back(report);
                return;
            }
        }
        self.noteDrop();
    }
    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn noteDrop(&self) {
        let _ = self
            .dropped
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_add(1))
            });
    }
    /// Requested periodic cadence for future verdicts; None requests close reports only.
    /// This does not acknowledge native delivery or modify already admitted flows.
    pub fn frequency(&self) -> Option<macosReportFrequency> {
        self.frequency
    }
    /// Removes at most limit records, preserving FIFO order and remaining records.
    pub fn drain(&self, limit: usize) -> io::Result<Vec<macosFlowReport>> {
        if limit == 0 || limit > self.capacity {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid report drain limit",
            ));
        }
        let mut queue = self
            .queue
            .lock()
            .map_err(|_| io::Error::other("Report queue poisoned"))?;
        let count = limit.min(queue.len());
        Ok(queue.drain(..count).collect())
    }
    /// Saturating local capacity/contention/panic drops only. Native losses/coverage remain unknown.
    pub fn droppedReports(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}
#[cfg(any(target_os = "macos", test))]
pub(crate) fn nativeCounts(
    event: isize,
    counts: impl FnOnce() -> (u64, u64),
) -> Option<(u64, u64)> {
    matches!(event, 3 | 4).then(counts)
}
#[cfg(test)]
mod checks {
    use super::*;
    fn record(event: isize) -> macosFlowReport {
        macosFlowReport {
            processes: None,
            event,
            action: 1,
            flowId: Some("private-flow".into()),
            appIdentifier: Some("private-app".into()),
            direction: None,
            socketFamily: None,
            socketType: None,
            socketProtocol: None,
            localEndpoint: None,
            remoteEndpoint: Some("192.0.2.1:443".parse().unwrap()),
            nativeByteCounts: None,
        }
    }
    #[test]
    fn boundedFifoRetainsRemainderAndReportsDrops() {
        assert!(macosFilterReports::new(0, None).is_err());
        assert!(macosFilterReports::new(16_385, None).is_err());
        let reports = macosFilterReports::new(2, None).unwrap();
        reports.push(record(1));
        reports.push(record(2));
        reports.push(record(3));
        assert_eq!(reports.droppedReports(), 1);
        assert!(reports.drain(0).is_err());
        assert!(reports.drain(3).is_err());
        assert_eq!(reports.drain(1).unwrap()[0].event, 1);
        assert_eq!(reports.drain(2).unwrap()[0].event, 2);
        assert!(reports.drain(2).unwrap().is_empty());
        let held = reports.queue.lock().unwrap();
        reports.push(record(4));
        drop(held);
        assert_eq!(reports.droppedReports(), 2);
        reports.dropped.store(u64::MAX, Ordering::Relaxed);
        reports.noteDrop();
        assert_eq!(reports.droppedReports(), u64::MAX);
    }
    #[test]
    fn countsOnlyBelongToClosedAndStatisticsEvents() {
        for event in [3, 4] {
            assert_eq!(nativeCounts(event, || (7, 9)), Some((7, 9)));
        }
        for event in [-1, 0, 1, 2, 5, isize::MAX] {
            assert_eq!(
                nativeCounts(event, || panic!("unavailable counts read")),
                None
            );
        }
    }
    #[test]
    fn periodicSelectionIsExplicitAndDoesNotChangeCounts() {
        assert_eq!(macosFilterReports::new(1, None).unwrap().frequency(), None);
        for (frequency, native) in [
            (macosReportFrequency::low, 1),
            (macosReportFrequency::medium, 2),
            (macosReportFrequency::high, 3),
        ] {
            assert_eq!(frequency.nativeValue(), native);
            let reports = macosFilterReports::new(1, Some(frequency)).unwrap();
            assert_eq!(reports.frequency(), Some(frequency));
            let mut value = record(4);
            value.nativeByteCounts = Some((71, 97));
            reports.push(value);
            assert_eq!(
                reports.drain(1).unwrap()[0].nativeByteCounts,
                Some((71, 97))
            );
        }
        assert!(macosFilterReports::new(0, Some(macosReportFrequency::high)).is_err());
    }
    #[test]
    fn debugDoesNotExposeMetadata() {
        let output = format!("{:?}", record(3));
        for private in ["private-flow", "private-app", "192.0.2.1", "443"] {
            assert!(!output.contains(private));
        }
    }
}

#[cfg(test)]
mod processEvidenceChecks {
    use super::*;
    #[test]
    fn processCaptureIsExplicitAndDoesNotCreateReports() {
        let source = macosFilterReports::new(1, None).unwrap();
        assert!(!source.capturesProcesses());
        source.enableProcessEvidence();
        source.enableProcessEvidence();
        assert!(source.capturesProcesses());
        assert!(source.drain(1).unwrap().is_empty());
    }
    #[test]
    fn processRolesRemainDistinctAndDebugIsPrivate() {
        let evidence = macosFlowProcesses {
            sourceApp: Some(macosAuditProcess {
                processId: 456789,
                processVersion: 112233,
            }),
            sourceProcess: None,
        };
        assert_ne!(evidence.sourceApp, evidence.sourceProcess);
        let formatted = format!("{evidence:?}");
        assert!(!formatted.contains("456789") && !formatted.contains("112233"));
    }
}
