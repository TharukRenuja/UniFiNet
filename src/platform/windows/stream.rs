//! Owned query side of an explicitly caller-processed Windows observation stream.
#![allow(non_camel_case_types, non_snake_case)]
use super::{
    consumer::{windowsTraceCancellation, windowsTraceConsumer},
    trace::{startWindowsTrace, windowsTraceController},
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
    #[test]
    fn querySessionCanMoveToHostWithoutMovingNativeProcessor() {
        fn requireSend<value: Send>() {}
        requireSend::<super::session>();
        requireSend::<crate::observe::traffic::trafficSession>();
    }
}
