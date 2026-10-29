//! Explicit provider subscription or signed remote report client; no filter activation.
#![allow(non_snake_case, non_camel_case_types)]
use crate::observe::{
    reports::macosFilterReports,
    traffic::{flowReadout, providerLosses},
};
use std::{io, sync::Arc};
#[cfg(feature = "macosXpc")]
#[path = "remote.rs"]
mod remote;
pub(crate) enum session {
    provider(Arc<macosFilterReports>),
    #[cfg(all(target_os = "macos", feature = "macosXpc"))]
    remote(std::sync::Mutex<remote::session>),
}
#[cfg(target_os = "macos")]
pub(crate) fn open(
    capacity: usize,
    frequency: Option<crate::observe::reports::macosReportFrequency>,
) -> io::Result<session> {
    Ok(session::provider(super::provider::openReports(
        capacity, frequency,
    )?))
}
#[cfg(all(target_os = "macos", feature = "macosXpc"))]
pub(crate) fn openService(
    service: &str,
    namespace: crate::protocols::xpc::macosXpcScope,
    peer: &crate::protocols::xpc::macosXpcIdentity,
    timeout: std::time::Duration,
) -> io::Result<session> {
    Ok(session::remote(std::sync::Mutex::new(remote::open(
        service, namespace, peer, timeout,
    )?)))
}
impl session {
    pub(crate) fn losses(&self) -> io::Result<providerLosses> {
        match self {
            Self::provider(reports) => Ok(providerLosses::macosFilter {
                droppedReports: reports.droppedReports(),
                nativeReportsLost: None,
            }),
            #[cfg(all(target_os = "macos", feature = "macosXpc"))]
            Self::remote(remote) => Ok(remote
                .lock()
                .map_err(|_| io::Error::other("Remote report session poisoned"))?
                .losses()),
        }
    }
    pub(crate) fn readFlowData(&self, limit: usize) -> io::Result<flowReadout> {
        match self {
            Self::provider(source) => Ok(flowReadout::macosReports {
                reports: source.drain(limit)?,
                losses: self.losses()?,
            }),
            #[cfg(all(target_os = "macos", feature = "macosXpc"))]
            Self::remote(remote) => remote
                .lock()
                .map_err(|_| io::Error::other("Remote report session poisoned"))?
                .read(limit),
        }
    }
    #[cfg(target_os = "macos")]
    pub(crate) fn closeWithLosses(self) -> io::Result<providerLosses> {
        match self {
            Self::provider(reports) => Ok(providerLosses::macosFilter {
                droppedReports: reports.droppedReports(),
                nativeReportsLost: None,
            }),
            #[cfg(feature = "macosXpc")]
            Self::remote(remote) => Ok(remote
                .into_inner()
                .map_err(|_| io::Error::other("Remote report session poisoned"))?
                .finish()),
        }
    }
}

#[cfg(test)]
mod checks {
    use super::*;
    use crate::observe::reports::macosFlowReport;
    #[test]
    fn adapterDrainsRawCountsAndKeepsLossUnknown() {
        let reports = Arc::new(macosFilterReports::new(1, None).unwrap());
        let report = macosFlowReport {
            processes: Some(crate::observe::reports::macosFlowProcesses {
                sourceApp: Some(crate::observe::reports::macosAuditProcess {
                    processId: 42,
                    processVersion: 7,
                }),
                sourceProcess: None,
            }),
            event: 3,
            action: 1,
            flowId: None,
            appIdentifier: None,
            direction: None,
            socketFamily: None,
            socketType: None,
            socketProtocol: None,
            localEndpoint: None,
            remoteEndpoint: None,
            nativeByteCounts: Some((17, 23)),
        };
        reports.push(report.clone());
        reports.push(report);
        let native = session::provider(reports.clone());
        assert!(native.readFlowData(0).is_err());
        assert!(native.readFlowData(2).is_err());
        let flowReadout::macosReports {
            reports: page,
            losses,
        } = native.readFlowData(1).unwrap()
        else {
            panic!("raw counts changed measurement kind");
        };
        assert_eq!(page[0].nativeByteCounts, Some((17, 23)));
        assert_eq!(
            page[0]
                .processes
                .as_ref()
                .unwrap()
                .sourceApp
                .as_ref()
                .unwrap()
                .processId,
            42
        );
        assert!(page[0].processes.as_ref().unwrap().sourceProcess.is_none());
        assert!(matches!(
            losses,
            providerLosses::macosFilter {
                droppedReports: 1,
                nativeReportsLost: None
            }
        ));
        let flowReadout::macosReports { reports: page, .. } = native.readFlowData(1).unwrap()
        else {
            panic!("wrong measurement kind");
        };
        assert!(page.is_empty());
        let weak = Arc::downgrade(&reports);
        drop(reports);
        drop(native);
        assert!(weak.upgrade().is_none());
    }
}
