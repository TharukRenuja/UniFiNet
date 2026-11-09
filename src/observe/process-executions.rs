//! Explicit native pidfd association for successful-exec samples.
#![allow(non_camel_case_types, non_snake_case)]
#[cfg(target_os = "linux")]
use super::Instant;
use super::{Arc, AtomicBool, File, executionSnapshot, io};
use crate::system::processes::processHandle;
use std::sync::atomic::Ordering;

pub struct processExecutionObservation {
    #[cfg(target_os = "linux")]
    native: crate::platform::linux::bindings::session,
    process: processHandle,
    epoch: Arc<AtomicBool>,
}
/// Linux: opens a separate successful-exec source keyed by a duplicate of this retained pidfd.
/// Owns process on success or failure. No numeric PID/start join, task migration or elevation.
/// Only one cell is host-created; events never allocate cells for unrelated tasks.
/// Before a successful observed exec the generation is unknown. Unsupported native capability
/// or permission errors propagate; other OSes return Unsupported. Loading can finish late.
pub fn openProcessExecutionObservation(
    scope: &File,
    process: processHandle,
) -> io::Result<processExecutionObservation> {
    #[cfg(target_os = "linux")]
    {
        if !process.isRunning()? {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Process has exited",
            ));
        }
        let native = crate::platform::linux::bindings::open(scope, &process)?;
        if !process.isRunning()? {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Process exited during acquisition",
            ));
        }
        Ok(processExecutionObservation {
            native,
            process,
            epoch: Arc::new(AtomicBool::new(true)),
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (scope, process);
        Err(io::ErrorKind::Unsupported.into())
    }
}
impl processExecutionObservation {
    /// The retained handle used for native task-storage association; no reopened numeric PID.
    /// Its identity's native PID/start basis remains distinct from the exec sample's basis.
    pub fn process(&self) -> &processHandle {
        &self.process
    }
    /// At most one record. Empty means no successful in-scope exec observed yet, not zero history.
    /// Native exit, missing storage, malformed/read failures or sticky faults retire this acquisition.
    /// Task replacement during nonleader exec can remove storage; that is unknown, never a rebind.
    /// Out-of-scope exec of the bound task latches a fault. This is still a sequential sample,
    /// not continuous membership, immutable image identity or a native enforcement barrier.
    pub fn read(&self) -> io::Result<executionSnapshot> {
        if !self.epoch.load(Ordering::Acquire) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        #[cfg(target_os = "linux")]
        {
            let queryStartedAt = Instant::now();
            let result = (|| {
                if !self.process.isRunning()? {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "Bound process has exited",
                    ));
                }
                let (sample, faults) = self.native.read()?;
                if !self.process.isRunning()? {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "Bound process exited during query",
                    ));
                }
                Ok(executionSnapshot {
                    records: sample.into_iter().collect(),
                    faults,
                    truncated: false,
                    queryStartedAt,
                    queryFinishedAt: Instant::now(),
                    epoch: self.epoch.clone(),
                })
            })();
            finishRead(&self.epoch, result)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::ErrorKind::Unsupported.into())
        }
    }
    /// Invalidates derived guards and drops native ownership; no quiescence or final sample claim.
    pub fn close(self) {}
}
impl Drop for processExecutionObservation {
    fn drop(&mut self) {
        self.epoch.store(false, Ordering::Release);
    }
}

#[cfg(any(target_os = "linux", test))]
fn finishRead(
    epoch: &AtomicBool,
    result: io::Result<executionSnapshot>,
) -> io::Result<executionSnapshot> {
    let unusable = match &result {
        Ok(snapshot) => {
            snapshot.faults.scopeCheckFailed
                || snapshot.faults.identityReadFailed
                || snapshot.faults.updateFailed
        }
        Err(_) => true,
    };
    if unusable {
        epoch.store(false, Ordering::Release);
    }
    result
}

#[cfg(test)]
mod checks {
    use super::*;
    use crate::observe::executions::executionFaults;
    fn startup(epoch: Arc<AtomicBool>) -> executionSnapshot {
        executionSnapshot {
            records: vec![],
            faults: executionFaults {
                scopeCheckFailed: false,
                identityReadFailed: false,
                updateFailed: false,
            },
            truncated: false,
            queryStartedAt: std::time::Instant::now(),
            queryFinishedAt: std::time::Instant::now(),
            epoch,
        }
    }
    #[test]
    fn zeroHistoryStaysUnknownWhileFaultsAndNativeErrorsRetire() {
        let epoch = Arc::new(AtomicBool::new(true));
        let snapshot = finishRead(&epoch, Ok(startup(epoch.clone()))).unwrap();
        assert!(epoch.load(Ordering::Acquire));
        assert!(snapshot.records.is_empty());
        assert!(snapshot.guard(123, 456).is_err());
        for index in 0..3 {
            let epoch = Arc::new(AtomicBool::new(true));
            let mut snapshot = startup(epoch.clone());
            match index {
                0 => snapshot.faults.scopeCheckFailed = true,
                1 => snapshot.faults.identityReadFailed = true,
                _ => snapshot.faults.updateFailed = true,
            }
            assert!(finishRead(&epoch, Ok(snapshot)).is_ok());
            assert!(!epoch.load(Ordering::Acquire));
        }
        let error = finishRead(&epoch, Err(io::Error::from_raw_os_error(5)))
            .err()
            .unwrap();
        assert_eq!(error.raw_os_error(), Some(5));
        assert!(!epoch.load(Ordering::Acquire));
    }
}
