//! Owned callback state; no borrowed native event is retained.
#![allow(non_snake_case, non_camel_case_types)]
use crate::observe::traffic::decodedFlowEvent;
use std::{
    io,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum windowsTracePhase {
    notStarted,
    processing,
    finished,
    failed,
}
impl windowsTracePhase {
    pub(super) fn requireReadable(self) -> io::Result<()> {
        if self == Self::failed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Windows trace processing failed; inspect the process result",
            ));
        }
        Ok(())
    }
}
struct state {
    handler: Box<dyn FnMut(io::Result<decodedFlowEvent>) -> bool + Send>,
    delivered: u64,
    unsupportedEvents: u64,
    decodeFailures: u64,
    stopped: bool,
    panicked: bool,
    exhausted: bool,
}
pub(super) struct context {
    inner: Mutex<state>,
    failed: AtomicBool,
    phase: AtomicU8,
}
impl context {
    pub(super) fn new(
        handler: impl FnMut(io::Result<decodedFlowEvent>) -> bool + Send + 'static,
    ) -> Self {
        Self {
            inner: Mutex::new(state {
                handler: Box::new(handler),
                delivered: 0,
                unsupportedEvents: 0,
                decodeFailures: 0,
                stopped: false,
                panicked: false,
                exhausted: false,
            }),
            failed: AtomicBool::new(false),
            phase: AtomicU8::new(0),
        }
    }
    pub(super) fn readPhase(&self) -> windowsTracePhase {
        match self.phase.load(Ordering::Acquire) {
            0 => windowsTracePhase::notStarted,
            1 => windowsTracePhase::processing,
            2 => windowsTracePhase::finished,
            _ => windowsTracePhase::failed,
        }
    }
    pub(super) fn beginProcessing(&self) {
        self.phase.store(1, Ordering::Release);
    }
    pub(super) fn endProcessing(&self, succeeded: bool) {
        self.phase
            .store(if succeeded { 2 } else { 3 }, Ordering::Release);
    }
    pub(super) fn deliver(&self, decode: impl FnOnce(u64) -> io::Result<decodedFlowEvent>) {
        let Ok(mut inner) = self.inner.try_lock() else {
            self.failed.store(true, Ordering::SeqCst);
            return;
        };
        if inner.stopped || self.failed.load(Ordering::SeqCst) {
            return;
        }
        let index = inner.delivered;
        let Some(next) = index.checked_add(1) else {
            inner.exhausted = true;
            inner.stopped = true;
            return;
        };
        inner.delivered = next;
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            let event = decode(index);
            if let Err(error) = &event {
                // Each outcome increments once, bounded by the checked delivered count.
                if error.kind() == io::ErrorKind::Unsupported && error.raw_os_error().is_none() {
                    inner.unsupportedEvents += 1;
                } else {
                    inner.decodeFailures += 1;
                }
            }
            (inner.handler)(event)
        }));
        match outcome {
            Ok(true) => (),
            Ok(false) => inner.stopped = true,
            Err(payload) => {
                // A custom panic payload destructor could itself unwind across the native ABI.
                std::mem::forget(payload);
                inner.panicked = true;
                inner.stopped = true;
            }
        }
    }
    pub(super) fn canContinue(&self) -> bool {
        if self.failed.load(Ordering::SeqCst) {
            return false;
        }
        match self.inner.try_lock() {
            Ok(inner) => !inner.stopped,
            Err(_) => {
                self.failed.store(true, Ordering::SeqCst);
                false
            }
        }
    }
    pub(super) fn readCounts(&self) -> io::Result<[u64; 3]> {
        let inner = self.inner.try_lock().map_err(|error| match error {
            std::sync::TryLockError::WouldBlock => io::Error::new(
                io::ErrorKind::WouldBlock,
                "Windows trace callback is active",
            ),
            std::sync::TryLockError::Poisoned(_) => {
                io::Error::other("Windows trace callback state is poisoned")
            }
        })?;
        Ok([
            inner.delivered,
            inner.unsupportedEvents,
            inner.decodeFailures,
        ])
    }
    /// Call only after native processing returns and callbacks have quiesced.
    pub(super) fn finish(&self) -> io::Result<(u64, bool, u64, u64)> {
        if self.failed.load(Ordering::SeqCst) {
            return Err(io::Error::other(
                "Windows trace callback synchronization failed",
            ));
        }
        let inner = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("Windows trace callback state is poisoned"))?;
        if inner.panicked {
            return Err(io::Error::other("Windows trace callback panicked"));
        }
        if inner.exhausted {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows trace sequence exhausted",
            ));
        }
        Ok((
            inner.delivered,
            inner.stopped,
            inner.unsupportedEvents,
            inner.decodeFailures,
        ))
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    use std::sync::Arc;
    #[test]
    fn stopPreservesSequenceAndSuppressesFurtherDelivery() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let captured = seen.clone();
        let state = context::new(move |event| {
            assert_eq!(event.unwrap_err().raw_os_error(), Some(5));
            captured.lock().unwrap().push(());
            false
        });
        state.deliver(|index| {
            assert_eq!(index, 0);
            Err(io::Error::from_raw_os_error(5))
        });
        state.deliver(|_| panic!("delivery after stop"));
        assert!(!state.canContinue());
        assert_eq!(state.finish().unwrap(), (1, true, 0, 1));
        assert_eq!(seen.lock().unwrap().len(), 1);
    }
    #[test]
    fn panicAndSequenceExhaustionAreTerminalWithoutUnwind() {
        let state = context::new(|_| panic!("private panic payload"));
        state.deliver(|_| Err(io::Error::other("fixture")));
        assert!(!state.canContinue());
        let error = state.finish().unwrap_err();
        assert!(!error.to_string().contains("private panic payload"));
        let decoding = context::new(|_| panic!("decoder panic must not reach handler"));
        decoding.deliver(|_| panic!("decoder failure"));
        assert!(!decoding.canContinue());
        assert!(decoding.finish().is_err());
        let state = context::new(|_| panic!("exhausted handler must not run"));
        state.inner.lock().unwrap().delivered = u64::MAX;
        state.deliver(|_| panic!("exhausted decoder must not run"));
        assert_eq!(
            state.finish().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
    #[test]
    fn continuingCallbacksFeedWindowWithoutReplayingIndices() {
        use crate::{
            observe::{
                traffic::{flowSample, trafficIdentity},
                window::flowWindow,
            },
            system::{addressFamily, socketEndpoint, socketProtocol},
        };
        let window = Arc::new(Mutex::new(flowWindow::new(1, None).unwrap()));
        let totals = window.clone();
        let state = context::new(move |event| {
            totals.lock().unwrap().record(event.unwrap()).unwrap();
            true
        });
        for step in 0..4 {
            state.deliver(|index| {
                Ok(decodedFlowEvent {
                    byteBasis: "fixtureBytes",
                    flow: flowSample {
                        sampleIndex: index,
                        nativeSocketCookie: None,
                        family: addressFamily::ipv4,
                        protocol: socketProtocol::udp,
                        localEndpoint: socketEndpoint {
                            address: "192.0.2.1".parse().unwrap(),
                            port: 12345,
                            scopeId: None,
                        },
                        remoteEndpoint: socketEndpoint {
                            address: "198.51.100.2".parse().unwrap(),
                            port: if step == 2 { 54 } else { 53 },
                            scopeId: None,
                        },
                        identity: trafficIdentity::processIdOnly { processId: 7 },
                        sentBytes: 4,
                        receivedBytes: 2,
                    },
                })
            });
        }
        assert_eq!(state.finish().unwrap(), (4, false, 0, 0));
        let batch = window.lock().unwrap().take();
        assert_eq!(batch.records.len(), 1);
        assert_eq!(batch.capacityDroppedEvents, 1);
        assert_eq!(
            (
                batch.records[0].flow.sentBytes,
                batch.records[0].flow.receivedBytes
            ),
            (12, 6)
        );
        assert_eq!(batch.records[0].flow.sampleIndex, 3);
    }
    #[test]
    fn failedProcessingDeniesReadsWhileSuccessfulFinishAllowsDrain() {
        let state = context::new(|_| true);
        state.readPhase().requireReadable().unwrap();
        state.beginProcessing();
        state.readPhase().requireReadable().unwrap();
        state.endProcessing(true);
        state.readPhase().requireReadable().unwrap();
        let failed = context::new(|_| true);
        failed.beginProcessing();
        failed.endProcessing(false);
        assert_eq!(
            failed.readPhase().requireReadable().unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(failed.readCounts().unwrap(), [0, 0, 0]);
    }
    #[test]
    fn processingPhaseRemainsReadableDuringCallbacks() {
        let state = Arc::new(context::new(|_| true));
        assert_eq!(state.readPhase(), windowsTracePhase::notStarted);
        state.beginProcessing();
        let guard = state.inner.lock().unwrap();
        let reader = state.clone();
        assert_eq!(
            std::thread::spawn(move || reader.readPhase())
                .join()
                .unwrap(),
            windowsTracePhase::processing
        );
        drop(guard);
        state.endProcessing(true);
        assert_eq!(state.readPhase(), windowsTracePhase::finished);
        let failed = context::new(|_| true);
        failed.beginProcessing();
        failed.endProcessing(false);
        assert_eq!(failed.readPhase(), windowsTracePhase::failed);
    }
    #[test]
    fn countReadDoesNotBlockOrFailDelivery() {
        let state = context::new(|_| true);
        assert_eq!(state.readCounts().unwrap(), [0, 0, 0]);
        let guard = state.inner.lock().unwrap();
        assert_eq!(
            state.readCounts().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(guard);
        assert!(state.canContinue());
        state.deliver(|_| Err(io::Error::from_raw_os_error(5)));
        assert_eq!(state.readCounts().unwrap(), [1, 0, 1]);
        assert!(state.canContinue());
    }
    #[test]
    fn headerSkipsAndNativeFailuresRemainDistinct() {
        let state = context::new(|_| true);
        state.deliver(|_| Err(io::Error::new(io::ErrorKind::Unsupported, "header")));
        state.deliver(|_| Err(io::Error::from_raw_os_error(50)));
        state.deliver(|_| Err(io::Error::new(io::ErrorKind::InvalidData, "schema")));
        assert_eq!(state.finish().unwrap(), (3, false, 1, 2));
    }
    #[test]
    fn concurrentOrReentrantDeliveryIsVisibleRatherThanBlocking() {
        let state = context::new(|_| true);
        let guard = state.inner.lock().unwrap();
        state.deliver(|_| panic!("contended decoder must not run"));
        drop(guard);
        assert!(!state.canContinue());
        assert!(state.finish().is_err());
    }
}
