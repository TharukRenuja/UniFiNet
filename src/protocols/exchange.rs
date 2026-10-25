//! Per-connection report requests; no native transport or timer is started.
#![allow(non_snake_case, non_camel_case_types)]
use super::{decodeMacosReportResponse, macosReportResponse};
use std::{
    io,
    time::{Duration, Instant},
};
struct pendingReport {
    requestId: u64,
    limit: usize,
    deadline: Instant,
}
/// Host-owned state for exactly one authenticated connection. Never share it across connections.
/// At most one request is outstanding; IDs never wrap or repeat within this exchange.
/// No transport, automatic timer, reconnection, native invalidation or authentication is supplied.
/// Create a fresh exchange only after binding a fresh connection and excluding old callbacks.
pub struct macosReportExchange {
    nextId: Option<u64>,
    pending: Option<pendingReport>,
    closed: bool,
}
pub fn newMacosReportExchange() -> macosReportExchange {
    macosReportExchange {
        nextId: Some(1),
        pending: None,
        closed: false,
    }
}
impl macosReportExchange {
    /// Reserves a request before sending it. Positive timeout covers response receipt and decode.
    /// If send fails, cancel this ID. An outstanding request stays busy until completed/cancelled
    /// or explicitly expired; an expired request is never silently replaced by begin.
    pub fn begin(&mut self, limit: usize, timeout: Duration) -> io::Result<u64> {
        if self.closed {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "Report exchange closed",
            ));
        }
        if timeout.is_zero()
            || !(1..=crate::observe::reports::maxMacosReportRecords).contains(&limit)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid report request bounds",
            ));
        }
        let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Report deadline is not representable",
            )
        })?;
        if self.pending.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Report request already pending",
            ));
        }
        let requestId = self
            .nextId
            .ok_or_else(|| io::Error::other("Report request IDs exhausted"))?;
        self.nextId = requestId.checked_add(1);
        self.pending = Some(pendingReport {
            requestId,
            limit,
            deadline,
        });
        Ok(requestId)
    }
    /// The only outstanding request, if any; correlation is local to this connection.
    pub fn pendingRequestId(&self) -> Option<u64> {
        self.pending.as_ref().map(|request| request.requestId)
    }
    /// Schedule a host timer from this deadline; no timer thread is created by the library.
    pub fn pendingDeadline(&self) -> Option<Instant> {
        self.pending.as_ref().map(|request| request.deadline)
    }
    /// Completes only the matching request, consuming it even if the peer sent a malformed body.
    /// Unknown/duplicate IDs leave any different outstanding request intact. Native NSData size
    /// must be checked before copying; the authenticated host receiver supplies these bytes.
    pub fn complete(
        &mut self,
        requestId: u64,
        status: u32,
        data: Option<&[u8]>,
    ) -> io::Result<macosReportResponse> {
        let request = self.takeAt(requestId, Instant::now())?;
        let result = decodeMacosReportResponse(requestId, request.limit, requestId, status, data);
        if Instant::now() >= request.deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Report response deadline expired",
            ));
        }
        result
    }
    fn takeAt(&mut self, requestId: u64, now: Instant) -> io::Result<pendingReport> {
        if self.closed {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "Report exchange closed",
            ));
        }
        if self
            .pending
            .as_ref()
            .is_none_or(|request| request.requestId != requestId)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "No matching report request",
            ));
        }
        let request = self.pending.take().expect("matching pending report");
        if now >= request.deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Report response deadline expired",
            ));
        }
        Ok(request)
    }
    /// Abandons one request locally. Does not undo a server-side drain or cancel native delivery.
    pub fn cancel(&mut self, requestId: u64) -> bool {
        if self
            .pending
            .as_ref()
            .is_some_and(|request| request.requestId == requestId)
        {
            self.pending = None;
            true
        } else {
            false
        }
    }
    /// Returns an expired request ID once so the host can resolve its waiter. Late replies fail.
    pub fn expire(&mut self) -> Option<u64> {
        self.expireAt(Instant::now())
    }
    fn expireAt(&mut self, now: Instant) -> Option<u64> {
        if self
            .pending
            .as_ref()
            .is_some_and(|request| now >= request.deadline)
        {
            self.pending.take().map(|request| request.requestId)
        } else {
            None
        }
    }
    /// Permanently forgets outstanding state. Call on interruption/invalidation/disposal and
    /// separately invalidate/release native objects; this does not stop filtering or revoke grants.
    pub fn close(&mut self) {
        self.closed = true;
        self.pending = None;
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    use crate::protocols::xpc::macosReportStatus;
    #[test]
    fn onePendingRequestRejectsUnknownAndRepeatedResponses() {
        let mut exchange = newMacosReportExchange();
        let id = exchange.begin(1, Duration::from_secs(30)).unwrap();
        assert_ne!(id, 0);
        assert_eq!(
            exchange
                .begin(1, Duration::from_secs(30))
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(exchange.complete(id + 1, 1, None).is_err());
        assert!(matches!(
            exchange.complete(id, 1, None).unwrap(),
            macosReportResponse::rejected(macosReportStatus::denied)
        ));
        assert!(exchange.complete(id, 1, None).is_err());
        assert!(exchange.begin(1, Duration::from_secs(30)).unwrap() > id);
    }
    #[test]
    fn validPageCompletesAndSendCancellationDoesNotReuseIds() {
        let mut exchange = newMacosReportExchange();
        let cancelled = exchange.begin(1, Duration::from_secs(30)).unwrap();
        assert!(exchange.cancel(cancelled));
        let id = exchange.begin(1, Duration::from_secs(30)).unwrap();
        assert!(id > cancelled);
        assert!(exchange.begin(0, Duration::from_secs(30)).is_err());
        let page = crate::observe::reports::macosReportPage {
            grantRevision: 7,
            reports: vec![],
            droppedReports: 3,
            nativeReportsLost: None,
        }
        .encode()
        .unwrap();
        match exchange.complete(id, 0, Some(&page)).unwrap() {
            macosReportResponse::page(value) => {
                assert_eq!(value.grantRevision, 7);
                assert_eq!(value.droppedReports, 3);
                assert_eq!(value.nativeReportsLost, None);
            }
            macosReportResponse::rejected(_) => panic!("expected report page"),
        }
        assert!(exchange.pendingDeadline().is_none());
        assert!(exchange.complete(id, 0, Some(&page)).is_err());
        let expired = exchange.begin(1, Duration::from_secs(30)).unwrap();
        exchange.pending.as_mut().unwrap().deadline = Instant::now();
        assert_eq!(exchange.expire(), Some(expired));
        assert_eq!(exchange.expire(), None);
    }
    #[test]
    fn expiredCancelledAndMalformedRequestsCannotCompleteLater() {
        let mut exchange = newMacosReportExchange();
        let id = exchange.begin(1, Duration::from_secs(30)).unwrap();
        let deadline = exchange.pendingDeadline().unwrap();
        assert_eq!(exchange.expireAt(deadline - Duration::from_nanos(1)), None);
        assert_eq!(exchange.expireAt(deadline), Some(id));
        assert_eq!(exchange.expireAt(deadline), None);
        assert!(exchange.complete(id, 1, None).is_err());
        let next = exchange.begin(1, Duration::from_secs(30)).unwrap();
        assert!(!exchange.cancel(id));
        assert!(exchange.cancel(next));
        assert!(!exchange.cancel(next));
        assert!(exchange.complete(next, 1, None).is_err());
        let malformed = exchange.begin(1, Duration::from_secs(30)).unwrap();
        assert!(exchange.complete(malformed, 0, None).is_err());
        assert!(exchange.complete(malformed, 1, None).is_err());
        assert!(exchange.pendingDeadline().is_none());
        let late = exchange.begin(1, Duration::from_secs(30)).unwrap();
        let deadline = exchange.pendingDeadline().unwrap();
        assert!(
            matches!(exchange.takeAt(late, deadline), Err(error) if error.kind() == io::ErrorKind::TimedOut)
        );
        assert!(exchange.pendingDeadline().is_none());
    }
    #[test]
    fn invalidBeginsPreserveStateAndCloseAndIdExhaustionArePermanent() {
        let mut exchange = newMacosReportExchange();
        for (limit, timeout) in [
            (0, Duration::from_secs(1)),
            (257, Duration::from_secs(1)),
            (1, Duration::ZERO),
            (1, Duration::MAX),
        ] {
            assert!(exchange.begin(limit, timeout).is_err());
        }
        assert!(exchange.pendingDeadline().is_none());
        exchange.nextId = Some(u64::MAX);
        let id = exchange.begin(256, Duration::from_secs(30)).unwrap();
        assert_eq!(id, u64::MAX);
        assert!(exchange.cancel(id));
        assert!(exchange.begin(1, Duration::from_secs(30)).is_err());
        exchange.close();
        exchange.close();
        assert_eq!(
            exchange
                .begin(1, Duration::from_secs(30))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
        let mut pending = newMacosReportExchange();
        let id = pending.begin(1, Duration::from_secs(30)).unwrap();
        pending.close();
        assert!(pending.pendingDeadline().is_none());
        assert!(pending.complete(id, 1, None).is_err());
    }
}
