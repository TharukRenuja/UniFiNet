//! One request and one unread result; native identity checks belong to the adapter.
#![allow(non_snake_case, non_camel_case_types)]
use super::{macosReportExchange, macosReportResponse, newMacosReportExchange};
use std::{io, time::Duration};
pub(crate) struct reportInbox {
    exchange: macosReportExchange,
    completed: Option<io::Result<macosReportResponse>>,
}
impl reportInbox {
    pub(crate) fn new() -> Self {
        Self {
            exchange: newMacosReportExchange(),
            completed: None,
        }
    }
    pub(crate) fn begin(&mut self, limit: usize, timeout: Duration) -> io::Result<u64> {
        if self.completed.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Report result has not been consumed",
            ));
        }
        self.exchange.begin(limit, timeout)
    }
    pub(crate) fn expects(&mut self, requestId: u64) -> bool {
        self.expire();
        self.exchange.pendingRequestId() == Some(requestId)
    }
    pub(crate) fn receive(&mut self, requestId: u64, status: u32, data: Option<&[u8]>) {
        if self.expects(requestId) {
            self.completed = Some(self.exchange.complete(requestId, status, data));
        }
    }
    pub(crate) fn failRequest(&mut self, requestId: u64, error: io::Error) {
        self.expire();
        if self.exchange.cancel(requestId) {
            self.completed = Some(Err(error));
        }
    }
    pub(crate) fn fail(&mut self, kind: io::ErrorKind) {
        self.exchange.close();
        // Keep an earlier specific failure when native invalidation follows its proxy error.
        if self.completed.as_ref().is_none_or(Result::is_ok) {
            self.completed = Some(Err(io::Error::new(kind, "Report connection closed")));
        }
    }
    fn expire(&mut self) {
        if self.exchange.expire().is_some() {
            self.completed = Some(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Report response deadline expired",
            )));
        }
    }
    pub(crate) fn take(&mut self) -> io::Result<Option<macosReportResponse>> {
        self.expire();
        self.completed.take().transpose()
    }
    pub(crate) fn close(&mut self) {
        self.exchange.close();
        self.completed = None;
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn unreadResultBackpressureAndObsoleteErrorsPreserveCurrentRequest() {
        let mut inbox = reportInbox::new();
        let first = inbox.begin(1, Duration::from_secs(30)).unwrap();
        inbox.receive(first, 1, None);
        assert_eq!(
            inbox.begin(1, Duration::from_secs(30)).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(matches!(
            inbox.take().unwrap().unwrap(),
            macosReportResponse::rejected(_)
        ));
        let second = inbox.begin(1, Duration::from_secs(30)).unwrap();
        inbox.receive(first, 0, None);
        inbox.failRequest(first, io::Error::from(io::ErrorKind::BrokenPipe));
        assert!(inbox.expects(second));
        assert!(inbox.take().unwrap().is_none());
        inbox.failRequest(second, io::Error::from(io::ErrorKind::BrokenPipe));
        assert_eq!(
            inbox.take().err().unwrap().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert!(inbox.take().unwrap().is_none());
    }
    #[test]
    fn nativeFailureClassificationSurvivesWithoutFormattingItsDomain() {
        let mut inbox = reportInbox::new();
        let id = inbox.begin(1, Duration::from_secs(30)).unwrap();
        let native = super::super::macosXpcError {
            domain: Some("sensitive-domain".into()),
            code: 4097,
        };
        assert!(!format!("{native:?} {native}").contains("sensitive-domain"));
        inbox.failRequest(id, io::Error::new(io::ErrorKind::ConnectionAborted, native));
        inbox.fail(io::ErrorKind::ConnectionAborted);
        let error = inbox.take().err().unwrap();
        let retained = error
            .get_ref()
            .unwrap()
            .downcast_ref::<super::super::macosXpcError>()
            .unwrap();
        assert_eq!(retained.code, 4097);
        assert_eq!(retained.domain.as_deref(), Some("sensitive-domain"));
    }
    #[test]
    fn disconnectionAndDisposalPermanentlyCloseAndDiscardUnreadData() {
        let mut inbox = reportInbox::new();
        let id = inbox.begin(1, Duration::from_secs(30)).unwrap();
        inbox.receive(id, 0, None);
        assert_eq!(
            inbox.take().err().unwrap().kind(),
            io::ErrorKind::InvalidData
        );
        let id = inbox.begin(1, Duration::from_secs(30)).unwrap();
        inbox.receive(id, 1, None);
        inbox.fail(io::ErrorKind::ConnectionAborted);
        assert_eq!(
            inbox.take().err().unwrap().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(
            inbox.begin(1, Duration::from_secs(30)).unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        inbox.close();
        assert!(inbox.take().unwrap().is_none());
        assert!(!inbox.expects(id));
    }
}
