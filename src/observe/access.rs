//! Read grants for a macOS report source; native transport binding remains host-owned.
#![allow(non_snake_case, non_camel_case_types)]
use super::reports::{macosFilterReports, macosFlowReport};
use std::{
    io,
    sync::{Arc, Mutex},
};
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct macosReportPage {
    pub grantRevision: u64,
    pub reports: Vec<macosFlowReport>,
    pub droppedReports: u64,
    /// None is unknown native loss, not zero.
    pub nativeReportsLost: Option<u64>,
}
struct grantState {
    revision: u64,
    readers: Vec<u32>,
    closed: bool,
}
/// Trusted host-owned access controller. This does not create or authenticate an XPC listener.
/// All listed users may drain the whole source; this is not per-user traffic filtering/broadcast.
pub struct macosReportAccess {
    reports: Arc<macosFilterReports>,
    state: Mutex<grantState>,
}
/// Starts with no readers, including root. The host must authorize every grant update separately.
pub fn newMacosReportAccess(reports: Arc<macosFilterReports>) -> macosReportAccess {
    macosReportAccess {
        reports,
        state: Mutex::new(grantState {
            revision: 0,
            readers: Vec::new(),
            closed: false,
        }),
    }
}
impl macosReportAccess {
    /// Replaces trusted reader grants using a strictly increasing nonzero in-process revision.
    /// At most64 distinct native UIDs; reserved UID rejected. An empty list revokes all readers.
    /// This method is for the trusted controller, never an unauthenticated exported operation.
    pub fn replaceReaders(&self, revision: u64, readers: &[u32]) -> io::Result<()> {
        if revision == 0 || readers.len() > 64 || readers.contains(&u32::MAX) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid reader grant update",
            ));
        }
        let mut readers = readers.to_vec();
        readers.sort_unstable();
        if readers.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Duplicate reader UID",
            ));
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("Report grants poisoned"))?;
        if state.closed {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "Report access closed",
            ));
        }
        if revision <= state.revision {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Reader revision did not advance",
            ));
        }
        state.revision = revision;
        state.readers = readers;
        Ok(())
    }
    /// Permanently denies future reads/grants. Does not disable filtering or detach other source
    /// owners. Already returned pages cannot be recalled; drop all source handles to detach.
    pub fn close(&self) -> io::Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("Report grants poisoned"))?;
        state.closed = true;
        state.readers.clear();
        Ok(())
    }
    /// Only callable within a native exported XPC method on its callback thread; no request UID.
    /// The host must bind that method to a signing-checked listener and authorized connection.
    /// No native interface, serialization, activation or per-action admin authority is supplied.
    #[cfg(target_os = "macos")]
    pub fn getPage(&self, limit: usize) -> io::Result<macosReportPage> {
        crate::platform::macos::reports::readPage(self, limit)
    }
    pub(crate) fn readForUser(&self, userId: u32, limit: usize) -> io::Result<macosReportPage> {
        if !(1..=256).contains(&limit) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Report page must contain 1..256 records",
            ));
        }
        // Serialize grant replacement with page admission/drain; denied reads never consume data.
        let state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("Report grants poisoned"))?;
        if state.closed {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "Report access closed",
            ));
        }
        if state.readers.binary_search(&userId).is_err() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Report reader denied",
            ));
        }
        let reports = self.reports.drain(limit)?;
        Ok(macosReportPage {
            grantRevision: state.revision,
            reports,
            droppedReports: self.reports.droppedReports(),
            nativeReportsLost: None,
        })
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    use crate::observe::reports::{macosFilterReports, macosFlowReport};
    use std::{io, sync::Arc};
    fn source() -> Arc<macosFilterReports> {
        let reports = Arc::new(macosFilterReports::new(2, None).unwrap());
        reports.push(macosFlowReport {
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
            nativeByteCounts: Some((19, 31)),
        });
        reports
    }
    #[test]
    fn denialRevocationAndInvalidPagesDoNotConsumeReports() {
        let reports = source();
        let access = newMacosReportAccess(reports.clone());
        for uid in [0, 1000] {
            assert!(
                matches!(access.readForUser(uid, 1), Err(error) if error.kind() == io::ErrorKind::PermissionDenied)
            );
        }
        access.replaceReaders(1, &[1000]).unwrap();
        assert!(access.readForUser(1000, 0).is_err());
        assert!(access.readForUser(1000, 257).is_err());
        assert!(access.readForUser(1000, 3).is_err());
        access.replaceReaders(2, &[]).unwrap();
        assert!(
            matches!(access.readForUser(1000, 1), Err(error) if error.kind() == io::ErrorKind::PermissionDenied)
        );
        assert!(access.replaceReaders(1, &[1000]).is_err());
        assert!(access.replaceReaders(2, &[1000]).is_err());
        access.replaceReaders(3, &[1000]).unwrap();
        let page = access.readForUser(1000, 1).unwrap();
        assert_eq!(page.grantRevision, 3);
        assert_eq!(page.reports[0].nativeByteCounts, Some((19, 31)));
        assert_eq!(page.nativeReportsLost, None);
        assert!(reports.drain(1).unwrap().is_empty());
    }
    #[test]
    fn poisonedGrantStateFailsClosedWithoutConsumingSource() {
        let reports = source();
        let access = newMacosReportAccess(reports.clone());
        access.replaceReaders(1, &[1000]).unwrap();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _held = access.state.lock().unwrap();
            panic!("controlled grant failure");
        }));
        assert!(
            matches!(access.readForUser(1000, 1), Err(error) if error.kind() == io::ErrorKind::Other)
        );
        assert!(access.replaceReaders(2, &[1000]).is_err());
        assert_eq!(reports.drain(1).unwrap().len(), 1);
    }
    #[test]
    fn invalidGrantUpdatesPreserveStateAndCloseCannotReopen() {
        let access = newMacosReportAccess(source());
        for (revision, readers) in [
            (0, vec![1000]),
            (1, vec![u32::MAX]),
            (1, vec![1000, 1000]),
            (1, (0..65).collect()),
        ] {
            assert!(access.replaceReaders(revision, &readers).is_err());
        }
        access.replaceReaders(1, &[0]).unwrap();
        assert_eq!(access.readForUser(0, 1).unwrap().reports.len(), 1);
        access.replaceReaders(u64::MAX, &[0]).unwrap();
        assert!(access.replaceReaders(2, &[0]).is_err());
        access.close().unwrap();
        access.close().unwrap();
        assert!(access.replaceReaders(2, &[0]).is_err());
        assert!(
            matches!(access.readForUser(0, 1), Err(error) if error.kind() == io::ErrorKind::NotConnected)
        );
    }
}
