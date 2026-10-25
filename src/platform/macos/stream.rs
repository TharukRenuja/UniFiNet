//! In-provider report subscription; no filter activation or cross-process transport.
#![allow(non_snake_case, non_camel_case_types)]
use crate::observe::{
    reports::macosFilterReports,
    traffic::{flowReadout, providerLosses},
};
use std::{io, sync::Arc};
pub(crate) struct session {
    reports: Arc<macosFilterReports>,
}
#[cfg(target_os = "macos")]
pub(crate) fn open(
    capacity: usize,
    frequency: Option<crate::observe::reports::macosReportFrequency>,
) -> io::Result<session> {
    Ok(session {
        reports: super::provider::openReports(capacity, frequency)?,
    })
}
impl session {
    pub(crate) fn losses(&self) -> providerLosses {
        providerLosses::macosFilter {
            droppedReports: self.reports.droppedReports(),
            nativeReportsLost: None,
        }
    }
    pub(crate) fn readFlowData(&self, limit: usize) -> io::Result<flowReadout> {
        let reports = self.reports.drain(limit)?;
        Ok(flowReadout::macosReports {
            reports,
            losses: self.losses(),
        })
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
        let native = session {
            reports: reports.clone(),
        };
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
