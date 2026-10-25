//! Owned query side of an explicitly caller-processed Windows observation stream.
#![allow(non_camel_case_types, non_snake_case)]
use super::{
    consumer::{windowsTraceCancellation, windowsTraceConsumer},
    trace::{startWindowsTrace, windowsTraceController, windowsTraceStatus},
    window::{openWindowsFlowConsumer, windowsFlowReader},
};
use crate::observe::traffic::{flowReadout, providerLosses};
use std::{
    io,
    sync::{Mutex, MutexGuard, TryLockError},
};
struct readState {
    controller: windowsTraceController,
    reader: windowsFlowReader,
}
pub(crate) struct session {
    inner: Mutex<readState>,
    control: windowsTraceCancellation,
}
pub(crate) fn open() -> io::Result<(session, windowsTraceConsumer)> {
    let mut controller = startWindowsTrace()?;
    let (processor, reader) = openWindowsFlowConsumer(&mut controller, 16384)?;
    let control = processor.cancellation();
    Ok((
        session {
            inner: Mutex::new(readState { controller, reader }),
            control,
        },
        processor,
    ))
}
impl session {
    fn query(&self) -> io::Result<MutexGuard<'_, readState>> {
        self.inner.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => io::Error::new(
                io::ErrorKind::WouldBlock,
                "Windows observation query is busy",
            ),
            TryLockError::Poisoned(_) => {
                io::Error::other("Windows observation query state is poisoned")
            }
        })
    }
    pub(crate) fn readFlowData(&self, limit: usize) -> io::Result<flowReadout> {
        let mut state = self.query()?;
        let readState { controller, reader } = &mut *state;
        reader.readFlowData(controller, limit)
    }
    pub(crate) fn losses(&self) -> io::Result<providerLosses> {
        let status = self.query()?.controller.readStatus()?;
        Ok(self.control.readDecodeCounts()?.lossReport(&status))
    }
    fn cleanup(&mut self) -> io::Result<Option<windowsTraceStatus>> {
        let delivery = self.control.close().map(|_| ());
        // Poison blocks queries, but must not skip cleanup of the owned controller.
        let state = self
            .inner
            .get_mut()
            .unwrap_or_else(|error| error.into_inner());
        let source = state.controller.stopWithStatus();
        delivery?;
        source
    }
    pub(crate) fn close(mut self) -> io::Result<()> {
        self.cleanup().map(|_| ())
    }
    pub(crate) fn closeWithLosses(mut self) -> io::Result<Option<providerLosses>> {
        let Some(status) = self.cleanup()? else {
            return Ok(None);
        };
        Ok(Some(self.control.readDecodeCounts()?.lossReport(&status)))
    }
    pub(crate) fn stopProcessing(&self) -> io::Result<()> {
        self.control.close().map(|_| ())
    }
}
impl Drop for session {
    fn drop(&mut self) {
        // The processing owner retains callback storage until ProcessTrace returns.
        let _ = self.control.close();
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    fn stopped() -> session {
        session {
            inner: Mutex::new(readState {
                controller: super::super::trace::stopped(),
                reader: windowsFlowReader::new(1).unwrap(),
            }),
            control: super::super::consumer::closed(),
        }
    }
    #[test]
    fn explicitCloseReleasesStoppedAndPoisonedOwnersWithoutNativeCalls() {
        stopped().close().unwrap();
        assert!(stopped().closeWithLosses().unwrap().is_none());
        let source = stopped();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut guard = source.inner.lock().unwrap();
            assert!(guard.controller.readStatus().is_err());
            panic!("query poison fixture");
        }));
        assert!(source.query().is_err());
        source.close().unwrap();
    }

    #[test]
    fn querySessionCanMoveToHostWithoutMovingNativeProcessor() {
        fn requireSend<value: Send>() {}
        requireSend::<super::session>();
        requireSend::<crate::observe::traffic::trafficSession>();
    }
}
