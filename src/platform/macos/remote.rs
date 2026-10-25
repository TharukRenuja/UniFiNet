//! Remote polling preserves page metadata and observed failures without inventing source losses.
#![allow(non_snake_case, non_camel_case_types)]
use crate::{
    observe::{
        reports::macosReportPage,
        traffic::{flowReadout, providerLosses},
    },
    protocols::xpc::macosReportMinInterval,
};
use std::{
    io,
    time::{Duration, Instant},
};
struct remoteState {
    pendingLimit: Option<usize>,
    lastCompleted: Option<Instant>,
    droppedReports: Option<u64>,
    nativeReportsLost: Option<u64>,
    grantRevision: Option<u64>,
    failedRequests: u64,
    closed: bool,
}
impl remoteState {
    fn new() -> Self {
        Self {
            pendingLimit: None,
            lastCompleted: None,
            droppedReports: None,
            nativeReportsLost: None,
            grantRevision: None,
            failedRequests: 0,
            closed: false,
        }
    }
    fn validate(&self, limit: usize) -> io::Result<()> {
        if self.closed {
            return Err(io::Error::from(io::ErrorKind::NotConnected));
        }
        if !(1..=crate::observe::reports::maxMacosReportRecords).contains(&limit)
            || self.pendingLimit.is_some_and(|pending| pending != limit)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Remote page limit must be 1..256 and match the pending request",
            ));
        }
        Ok(())
    }
    fn ready(&self, now: Instant) -> bool {
        !self.closed
            && self.pendingLimit.is_none()
            && self.lastCompleted.is_none_or(|last| {
                now.checked_duration_since(last)
                    .is_some_and(|elapsed| elapsed >= macosReportMinInterval)
            })
    }
    fn accept(&mut self, page: macosReportPage, now: Instant) -> io::Result<flowReadout> {
        if self.pendingLimit.take().is_none() {
            self.closed = true;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Unsolicited remote page",
            ));
        }
        self.lastCompleted = Some(now);
        self.droppedReports = Some(page.droppedReports);
        self.nativeReportsLost = page.nativeReportsLost;
        self.grantRevision = Some(page.grantRevision);
        Ok(flowReadout::macosRemoteReports { page })
    }
    fn receive(
        &mut self,
        response: io::Result<Option<crate::protocols::xpc::macosReportResponse>>,
        now: Instant,
    ) -> io::Result<Option<flowReadout>> {
        use crate::protocols::xpc::{macosReportResponse, macosReportStatus};
        let result = match response {
            Ok(Some(macosReportResponse::page(page))) => self.accept(page, now).map(Some),
            Ok(Some(macosReportResponse::rejected(status))) => Err(io::Error::new(
                match status {
                    macosReportStatus::denied => io::ErrorKind::PermissionDenied,
                    macosReportStatus::invalidRequest => io::ErrorKind::InvalidInput,
                    macosReportStatus::unavailable => io::ErrorKind::NotConnected,
                    macosReportStatus::internalError => io::ErrorKind::Other,
                    macosReportStatus::success => io::ErrorKind::InvalidData,
                },
                "Remote report request rejected",
            )),
            Err(error) => Err(error),
            Ok(None) => Ok(None),
        };
        if result.is_err() {
            self.fail();
        }
        result
    }
    fn fail(&mut self) {
        if self.pendingLimit.take().is_some() {
            self.failedRequests = self.failedRequests.saturating_add(1);
        }
        self.closed = true;
    }
    fn losses(&self) -> providerLosses {
        providerLosses::macosRemoteFilter {
            droppedReports: self.droppedReports,
            nativeReportsLost: self.nativeReportsLost,
            grantRevision: self.grantRevision,
            failedRequests: self.failedRequests,
        }
    }
}
#[cfg(target_os = "macos")]
pub(crate) struct session {
    client: crate::protocols::xpc::macosReportClient,
    state: remoteState,
    timeout: Duration,
}
#[cfg(target_os = "macos")]
pub(super) fn open(
    service: &str,
    namespace: crate::protocols::xpc::macosXpcScope,
    peer: &crate::protocols::xpc::macosXpcIdentity,
    timeout: Duration,
) -> io::Result<session> {
    if timeout.is_zero() || Instant::now().checked_add(timeout).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid remote request timeout",
        ));
    }
    Ok(session {
        client: crate::protocols::xpc::newMacosReportClient(service, namespace, peer)?,
        state: remoteState::new(),
        timeout,
    })
}
#[cfg(target_os = "macos")]
impl session {
    pub(super) fn losses(&self) -> providerLosses {
        self.state.losses()
    }
    pub(super) fn read(&mut self, limit: usize) -> io::Result<flowReadout> {
        self.state.validate(limit)?;
        match self
            .state
            .receive(self.client.takeResponse(), Instant::now())
        {
            Ok(Some(readout)) => Ok(readout),
            Err(error) => {
                self.client.close();
                Err(error)
            }
            Ok(None) => {
                if self.state.ready(Instant::now()) {
                    match self.client.request(limit, self.timeout) {
                        Ok(_) => self.state.pendingLimit = Some(limit),
                        Err(error) => {
                            self.state.fail();
                            self.client.close();
                            return Err(error);
                        }
                    }
                }
                Err(io::Error::from(io::ErrorKind::WouldBlock))
            }
        }
    }
    pub(super) fn finish(mut self) -> providerLosses {
        self.state.fail();
        self.client.close();
        self.state.losses()
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn waitingCooldownAndPageMetadataNeverBecomeEmptySuccessOrZeroLoss() {
        let mut state = remoteState::new();
        let now = Instant::now();
        assert!(matches!(
            state.losses(),
            providerLosses::macosRemoteFilter {
                droppedReports: None,
                grantRevision: None,
                failedRequests: 0,
                ..
            }
        ));
        assert!(state.validate(0).is_err());
        assert!(state.validate(257).is_err());
        assert!(state.ready(now));
        state.pendingLimit = Some(2);
        assert!(!state.ready(now));
        assert!(state.validate(1).is_err());
        state.validate(2).unwrap();
        let page = crate::observe::reports::macosReportPage {
            grantRevision: 7,
            reports: vec![],
            droppedReports: 3,
            nativeReportsLost: None,
        };
        let readout = state.accept(page, now).unwrap();
        assert!(
            matches!(readout, flowReadout::macosRemoteReports { page } if page.grantRevision == 7 && page.reports.is_empty())
        );
        assert!(!state.ready(now + macosReportMinInterval - Duration::from_nanos(1)));
        assert!(state.ready(now + macosReportMinInterval));
        assert!(matches!(
            state.losses(),
            providerLosses::macosRemoteFilter {
                droppedReports: Some(3),
                grantRevision: Some(7),
                nativeReportsLost: None,
                failedRequests: 0
            }
        ));
    }
    #[test]
    fn pendingDenialAndNativeFailureUseTheActualReceiveTransition() {
        use crate::protocols::xpc::{macosReportResponse, macosReportStatus};
        let mut state = remoteState::new();
        state.pendingLimit = Some(1);
        assert!(state.receive(Ok(None), Instant::now()).unwrap().is_none());
        assert_eq!(state.pendingLimit, Some(1));
        assert_eq!(
            state
                .receive(
                    Ok(Some(macosReportResponse::rejected(
                        macosReportStatus::denied
                    ))),
                    Instant::now()
                )
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(state.closed);
        assert_eq!(state.failedRequests, 1);
        let mut native = remoteState::new();
        native.pendingLimit = Some(1);
        let error = io::Error::new(
            io::ErrorKind::ConnectionAborted,
            crate::protocols::xpc::macosXpcError {
                domain: None,
                code: 4097,
            },
        );
        let error = native.receive(Err(error), Instant::now()).err().unwrap();
        assert_eq!(
            error
                .get_ref()
                .unwrap()
                .downcast_ref::<crate::protocols::xpc::macosXpcError>()
                .unwrap()
                .code,
            4097
        );
        assert_eq!(native.failedRequests, 1);
        assert!(native.validate(1).is_err());
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn invalidTimeoutCannotActivateARemoteClient() {
        let peer = crate::protocols::xpc::newMacosXpcIdentity("AB12CD34EF", "org.unifinet.fixture")
            .unwrap();
        for timeout in [Duration::ZERO, Duration::MAX] {
            assert!(
                matches!(open("org.unifinet.fixture", crate::protocols::xpc::macosXpcScope::user, &peer, timeout), Err(error) if error.kind() == io::ErrorKind::InvalidInput)
            );
        }
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn commonQueryOwnershipRemainsSendAndSync() {
        fn sendSync<T: Send + Sync>() {}
        sendSync::<crate::observe::traffic::trafficSession>();
    }
    #[test]
    fn failuresAndAbandonmentCountSubmittedReadsOnceAndPreserveLastCounters() {
        let mut state = remoteState::new();
        state.pendingLimit = Some(1);
        state
            .accept(
                crate::observe::reports::macosReportPage {
                    grantRevision: 2,
                    reports: vec![],
                    droppedReports: 0,
                    nativeReportsLost: Some(0),
                },
                Instant::now(),
            )
            .unwrap();
        state.pendingLimit = Some(1);
        state.fail();
        state.fail();
        assert!(state.validate(1).is_err());
        assert!(matches!(
            state.losses(),
            providerLosses::macosRemoteFilter {
                droppedReports: Some(0),
                grantRevision: Some(2),
                nativeReportsLost: Some(0),
                failedRequests: 1
            }
        ));
        let mut idle = remoteState::new();
        idle.fail();
        assert!(matches!(
            idle.losses(),
            providerLosses::macosRemoteFilter {
                failedRequests: 0,
                ..
            }
        ));
    }
}
