//! Explicit successful-exec observations; sampled generations are not continuous enforcement.
#![allow(non_snake_case, non_camel_case_types)]
use std::{fmt, fs::File, io, sync::Arc, time::Instant};

/// Initial PID-namespace identity and group-leader start_boottime nanoseconds.
/// This start basis cannot be equated with procfs start ticks or executable-file identity.
#[derive(Clone, PartialEq, Eq)]
pub struct executionSample {
    pub processId: u32,
    pub processStartedNs: u64,
    /// Successful exec hooks observed in scope since this observation opened, starting at one.
    pub executions: u64,
}
impl fmt::Debug for executionSample {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str("executionSample { identity: <redacted> }")
    }
}

/// Sticky diagnostics for the entire acquisition; any true flag defeats continuity inference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct executionFaults {
    pub scopeCheckFailed: bool,
    pub identityReadFailed: bool,
    pub updateFailed: bool,
}
#[derive(Clone)]
pub struct executionSnapshot {
    pub records: Vec<executionSample>,
    pub faults: executionFaults,
    pub truncated: bool,
    pub queryStartedAt: Instant,
    pub queryFinishedAt: Instant,
    epoch: Arc<()>,
}
impl executionSnapshot {
    /// Process-local acquisition identity only; neither serialization nor a durable authority.
    pub fn sameSession(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.epoch, &other.epoch)
    }
}

pub struct executionObservation {
    #[cfg(target_os = "linux")]
    epoch: Arc<()>,
    #[cfg(target_os = "linux")]
    native: crate::platform::linux::executions::session,
}
/// Attaches a separate Linux successful-exec hook, filtering in-kernel to this cgroup-v2 subtree.
/// Caller authorizes native BPF acquisition. No elevation, cgroup creation/migration, paths,
/// arguments, workers or network hooks. Windows/macOS return Unsupported.
/// Existing processes have unknown pre-attach generations; absent rows never mean zero execs.
/// Tasks may leave/re-enter scope; execs outside scope are invisible. Native loading can block.
pub fn openExecutionObservation(scope: &File) -> io::Result<executionObservation> {
    #[cfg(target_os = "linux")]
    {
        Ok(executionObservation {
            epoch: Arc::new(()),
            native: crate::platform::linux::executions::open(scope)?,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = scope;
        Err(io::ErrorKind::Unsupported.into())
    }
}
impl executionObservation {
    /// Bounded sequential native-map read, not an atomic kernel snapshot or liveness check.
    /// No entries are deleted: exited identities persist until close and saturation is explicit.
    /// Same-file re-exec increments too. Equal counts do not prove uninterrupted scope membership,
    /// code integrity, a current image grant or absence of exec after this query.
    pub fn read(&self, maxRecords: usize) -> io::Result<executionSnapshot> {
        if !(1..=16384).contains(&maxRecords) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Expected 1..=16384 exec records",
            ));
        }
        #[cfg(target_os = "linux")]
        {
            let queryStartedAt = Instant::now();
            let (records, faults, truncated) = self.native.read(maxRecords)?;
            Ok(executionSnapshot {
                records,
                faults,
                truncated,
                queryStartedAt,
                queryFinishedAt: Instant::now(),
                epoch: self.epoch.clone(),
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::ErrorKind::Unsupported.into())
        }
    }
    /// Detaches the owned link and closes maps. This supplies no final snapshot/quiescence proof.
    pub fn close(self) {}
}

#[cfg(test)]
mod checks {
    use super::*;
    fn snapshot(epoch: Arc<()>) -> executionSnapshot {
        executionSnapshot {
            records: vec![],
            faults: executionFaults {
                scopeCheckFailed: false,
                identityReadFailed: false,
                updateFailed: false,
            },
            truncated: false,
            queryStartedAt: Instant::now(),
            queryFinishedAt: Instant::now(),
            epoch,
        }
    }
    #[test]
    fn acquisitionIdentityDoesNotSurviveReopenAndDebugIsPrivate() {
        let first = snapshot(Arc::new(()));
        assert!(first.sameSession(&first.clone()));
        assert!(!first.sameSession(&snapshot(Arc::new(()))));
        let sample = executionSample {
            processId: 987654,
            processStartedNs: 123456789,
            executions: 17,
        };
        let text = format!("{sample:?}");
        for private in ["987654", "123456789", "17"] {
            assert!(!text.contains(private));
        }
    }
}
