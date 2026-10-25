//! Report server request bounds; no native caller claims are accepted here.
#![allow(non_snake_case, non_camel_case_types)]
use std::time::Duration;
/// At most eight admitted or configuring report connections per server instance.
#[allow(non_upper_case_globals)]
pub const maxMacosReportConnections: usize = 8;
/// Minimum interval between requests on one server connection. Faster clients are disconnected.
#[allow(non_upper_case_globals)]
pub const macosReportMinInterval: Duration = Duration::from_millis(250);
#[cfg(any(target_os = "macos", test))]
pub(crate) struct reportRequestGate {
    last: Option<(u64, std::time::Instant)>,
}
#[cfg(any(target_os = "macos", test))]
impl reportRequestGate {
    pub(crate) fn new() -> Self {
        Self { last: None }
    }
    pub(crate) fn admit(&mut self, requestId: u64, limit: u32, now: std::time::Instant) -> bool {
        if requestId == 0
            || !(1..=crate::observe::reports::maxMacosReportRecords as u32).contains(&limit)
        {
            return false;
        }
        if let Some((lastId, lastAt)) = self.last {
            if requestId <= lastId
                || now
                    .checked_duration_since(lastAt)
                    .is_none_or(|elapsed| elapsed < macosReportMinInterval)
            {
                return false;
            }
        }
        self.last = Some((requestId, now));
        true
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    use std::time::{Duration, Instant};
    #[test]
    fn invalidRequestsDoNotAdvanceAndRepeatedOrFastRequestsAreRejected() {
        let now = Instant::now();
        let mut gate = reportRequestGate::new();
        for (id, limit) in [(0, 1), (1, 0), (1, 257)] {
            assert!(!gate.admit(id, limit, now));
        }
        assert!(gate.admit(1, 256, now));
        let later = now + macosReportMinInterval;
        assert!(!gate.admit(1, 1, later));
        assert!(!gate.admit(2, 1, later - Duration::from_nanos(1)));
        assert!(!gate.admit(2, 1, now - Duration::from_nanos(1)));
        assert!(gate.admit(2, 1, later));
        assert!(gate.admit(u64::MAX, 1, later + macosReportMinInterval));
        assert!(!gate.admit(1, 1, later + macosReportMinInterval * 2));
    }
}
