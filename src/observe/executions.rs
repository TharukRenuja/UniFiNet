//! Explicit successful-exec observations; sampled generations are not continuous enforcement.
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    fmt,
    fs::File,
    io,
    sync::{Arc, atomic::AtomicBool},
    time::Instant,
};

#[path = "execution-guard.rs"]
mod guard;
pub use guard::executionGuard;

#[cfg(feature = "processInfo")]
#[path = "process-executions.rs"]
mod process;
#[cfg(feature = "processInfo")]
pub use process::{openProcessExecutionObservation, processExecutionObservation};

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
    epoch: Arc<AtomicBool>,
}
impl executionSnapshot {
    /// Process-local acquisition identity only; neither serialization nor a durable authority.
    pub fn sameSession(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.epoch, &other.epoch)
    }
}

pub struct executionObservation {
    #[cfg(target_os = "linux")]
    epoch: Arc<AtomicBool>,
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
            epoch: Arc::new(AtomicBool::new(true)),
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
impl Drop for executionObservation {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        self.epoch
            .store(false, std::sync::atomic::Ordering::Release);
    }
}

#[cfg(test)]
mod checks {
    use super::*;
    use std::sync::atomic::Ordering;
    fn snapshot(epoch: Arc<AtomicBool>) -> executionSnapshot {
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
        let first = snapshot(Arc::new(AtomicBool::new(true)));
        assert!(first.sameSession(&first.clone()));
        assert!(!first.sameSession(&snapshot(Arc::new(AtomicBool::new(true)))));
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

    fn later(first: &executionSnapshot, count: u64) -> executionSnapshot {
        let mut result = first.clone();
        result.records = vec![executionSample {
            processId: 123,
            processStartedNs: 456,
            executions: count,
        }];
        result.queryStartedAt = first.queryFinishedAt + std::time::Duration::from_secs(1);
        result.queryFinishedAt = result.queryStartedAt + std::time::Duration::from_millis(1);
        result
    }
    fn baseline() -> executionSnapshot {
        later(&snapshot(Arc::new(AtomicBool::new(true))), 1)
    }

    #[test]
    fn repeatedExecChangesEvenWhenFileIdentityCouldStayEqualAndRetirementIsPermanent() {
        let first = baseline();
        for count in [2, 3, u64::MAX] {
            let mut guard = first.guard(123, 456).unwrap();
            let unchanged = later(&first, 1);
            assert!(!guard.retireIfChanged(Ok(&unchanged)).unwrap());
            assert!(
                guard
                    .retireIfChanged(Ok(&later(&unchanged, count)))
                    .unwrap()
            );
            assert!(guard.isRetired());
            assert!(guard.retireIfChanged(Ok(&later(&unchanged, 1))).unwrap());
        }
        let mut high = first.clone();
        high.records[0].executions = 3;
        let mut guard = high.guard(123, 456).unwrap();
        assert!(guard.retireIfChanged(Ok(&later(&high, 1))).unwrap());
    }
    #[test]
    fn missingLossReopenAndReorderedQueriesPermanentlyInvalidate() {
        let first = baseline();
        let mut invalid = Vec::new();
        let mut changed = later(&first, 1);
        changed.records.clear();
        invalid.push(changed);
        let mut changed = later(&first, 1);
        changed.records[0].processStartedNs += 1;
        invalid.push(changed);
        let mut changed = later(&first, 1);
        changed.truncated = true;
        invalid.push(changed);
        let mut changed = later(&first, 1);
        changed.faults.scopeCheckFailed = true;
        invalid.push(changed);
        let mut changed = later(&first, 1);
        changed.faults.identityReadFailed = true;
        invalid.push(changed);
        let mut changed = later(&first, 1);
        changed.faults.updateFailed = true;
        invalid.push(changed);
        let mut changed = later(&first, 1);
        changed.epoch = Arc::new(AtomicBool::new(true));
        invalid.push(changed);
        let mut changed = later(&first, 1);
        changed.records.push(changed.records[0].clone());
        invalid.push(changed);
        invalid.push(later(&first, 0));
        let mut changed = later(&first, 0);
        changed.queryFinishedAt = first.queryStartedAt;
        invalid.push(changed);
        invalid.push(first.clone());
        for changed in invalid {
            let mut guard = first.guard(123, 456).unwrap();
            assert!(guard.retireIfChanged(Ok(&changed)).is_err());
            assert!(guard.isRetired());
            assert!(guard.retireIfChanged(Ok(&later(&first, 1))).unwrap());
        }
        let mut guard = first.guard(123, 456).unwrap();
        let error = guard
            .retireIfChanged(Err(io::Error::from_raw_os_error(5)))
            .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(5));
        assert!(guard.isRetired());
        assert!(first.guard(0, 456).is_err());
        assert!(first.guard(123, 0).is_err());
        assert!(
            snapshot(Arc::new(AtomicBool::new(true)))
                .guard(123, 456)
                .is_err()
        );
        let mut guard = first.guard(123, 456).unwrap();
        first.epoch.store(false, Ordering::Release);
        assert!(guard.isRetired());
        assert!(guard.retireIfChanged(Ok(&later(&first, 1))).is_err());
        assert!(guard.isRetired());
        assert!(first.guard(123, 456).is_err());
    }

    #[cfg(feature = "hostPolicy")]
    #[test]
    fn retirementWithdrawsRequestsAndMemoryBeforeNativeAttemptAndRetainsBothErrors() {
        use crate::control::{
            executions::retireExecutionPolicy,
            flows::{
                flowPolicy, flowPolicyState, flowPolicyUpdate, policyRequest, policyRequestSession,
            },
        };
        let first = baseline();
        let mut current = flowPolicyState::default();
        current
            .publish(flowPolicy::new(u64::MAX, &[]).unwrap())
            .unwrap();
        let mut session = policyRequestSession::new([7; 32], b"native", b"scope").unwrap();
        let request = session
            .admit(
                &policyRequest::new([7; 32], 1, flowPolicyUpdate::revoke { revision: u64::MAX })
                    .unwrap()
                    .encode()
                    .unwrap(),
            )
            .unwrap();
        let revoke = session.revocationHandle();
        let mut guard = first.guard(123, 456).unwrap();
        let result = retireExecutionPolicy(
            &mut guard,
            Ok(&later(&first, 1)),
            &revoke,
            &mut current,
            || panic!("unchanged observation must not retire"),
        );
        assert!(!result.unwrap());
        assert!(current.snapshot().is_some());
        assert!(session.check(&request, b"native").is_ok());
        let result = retireExecutionPolicy(
            &mut guard,
            Err(io::Error::from_raw_os_error(5)),
            &revoke,
            &mut current,
            || {
                assert!(session.check(&request, b"native").is_err());
                Err(io::Error::from_raw_os_error(13))
            },
        )
        .unwrap_err();
        assert_eq!(result.observationError.unwrap().raw_os_error(), Some(5));
        assert_eq!(result.retirementError.unwrap().raw_os_error(), Some(13));
        assert!(current.snapshot().is_none());
        assert_eq!(current.revision(), u64::MAX);
        assert!(guard.isRetired());
        assert!(
            retireExecutionPolicy(
                &mut guard,
                Ok(&later(&first, 1)),
                &revoke,
                &mut current,
                || Ok(())
            )
            .unwrap()
        );
    }
    #[cfg(feature = "hostPolicy")]
    #[test]
    fn callbackPanicCannotLeaveOldPublicationOrRequestGateLive() {
        use crate::control::{
            executions::retireExecutionPolicy,
            flows::{
                flowPolicy, flowPolicyState, flowPolicyUpdate, policyRequest, policyRequestSession,
            },
        };
        let first = baseline();
        let mut current = flowPolicyState::default();
        current.publish(flowPolicy::new(9, &[]).unwrap()).unwrap();
        let mut session = policyRequestSession::new([7; 32], b"native", b"scope").unwrap();
        let request = session
            .admit(
                &policyRequest::new([7; 32], 1, flowPolicyUpdate::revoke { revision: 10 })
                    .unwrap()
                    .encode()
                    .unwrap(),
            )
            .unwrap();
        let revoke = session.revocationHandle();
        let mut guard = first.guard(123, 456).unwrap();
        let changed = later(&first, 2);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = retireExecutionPolicy(&mut guard, Ok(&changed), &revoke, &mut current, || {
                panic!("fixture native callback")
            });
        }));
        assert!(result.is_err());
        assert!(current.snapshot().is_none());
        assert_eq!(current.revision(), 9);
        assert!(session.check(&request, b"native").is_err());
        assert!(guard.isRetired());
    }
    #[cfg(feature = "hostPolicy")]
    #[test]
    fn acknowledgedRetirementKeepsBootstrapAndPublishedWatermarks() {
        use crate::control::{
            executions::retireExecutionPolicy,
            flows::{flowPolicy, flowPolicyState, policyRequestSession},
        };
        for revision in [0, 7, u64::MAX] {
            let first = baseline();
            let mut guard = first.guard(123, 456).unwrap();
            let mut current = flowPolicyState::default();
            if revision != 0 {
                current
                    .publish(flowPolicy::new(revision, &[]).unwrap())
                    .unwrap();
            }
            let session = policyRequestSession::new([7; 32], b"native", b"scope").unwrap();
            let calls = std::cell::Cell::new(0);
            assert!(
                retireExecutionPolicy(
                    &mut guard,
                    Ok(&later(&first, 2)),
                    &session.revocationHandle(),
                    &mut current,
                    || {
                        calls.set(calls.get() + 1);
                        Ok(())
                    }
                )
                .unwrap()
            );
            assert_eq!(calls.get(), 1);
            assert_eq!(current.revision(), revision);
            assert!(current.snapshot().is_none());
            assert!(guard.isRetired());
        }
    }

    #[cfg(all(feature = "hostPolicy", feature = "processInfo", target_os = "linux"))]
    mod scopes {
        use super::*;
        use crate::{
            control::executionScope::{executionProcessBinding, executionScope},
            system::processes::openProcess,
        };
        use std::{
            io::{BufRead, Write},
            process::{Child, Command, Stdio},
            time::Duration,
        };

        struct childGuard(Child);
        impl Drop for childGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        // Exec counts are synthetic; only retained process/image operations are native here.
        fn currentScope(
            first: &executionSnapshot,
            binding: executionProcessBinding,
        ) -> io::Result<executionScope> {
            let process = openProcess(std::process::id())?;
            let image = process.pinImage()?;
            executionScope::new(process, image, first.guard(123, 456)?, binding)
        }

        #[test]
        fn executionScopeRejectsUnknownAssociationAndRetiredGuard() {
            let first = baseline();
            assert!(
                matches!(currentScope(&first, executionProcessBinding::unknown), Err(error) if error.kind() == io::ErrorKind::InvalidInput)
            );
            let process = openProcess(std::process::id()).unwrap();
            let image = process.pinImage().unwrap();
            let mut guard = first.guard(123, 456).unwrap();
            guard.invalidate();
            assert!(
                matches!(executionScope::new(process, image, guard, executionProcessBinding::sameProcessInstance), Err(error) if error.kind() == io::ErrorKind::BrokenPipe)
            );
        }
        #[test]
        fn executionScopeKeepsNativeReadFailureAndRetirementIsPermanent() {
            let first = baseline();
            let mut scope =
                currentScope(&first, executionProcessBinding::sameProcessInstance).unwrap();
            assert_eq!(scope.identity().processId, std::process::id());
            assert_eq!(scope.image().identity(), scope.identity());
            assert!(!scope.check(Ok(&later(&first, 1))).unwrap());
            let error = scope
                .check(Err(io::Error::from_raw_os_error(5)))
                .unwrap_err();
            assert_eq!(error.raw_os_error(), Some(5));
            assert!(scope.isRetired());
            assert!(scope.check(Ok(&later(&first, 1))).unwrap());
            scope.close();
        }
        #[test]
        fn executionScopeRejectsWrongImageAndDetectsControlledChildExit() {
            let first = baseline();
            let mut child = childGuard(Command::new("/bin/sleep").arg("60").spawn().unwrap());
            let process = openProcess(child.0.id()).unwrap();
            let image = process.pinImage().unwrap();
            let wrongHandle = openProcess(std::process::id()).unwrap();
            assert!(
                matches!(executionScope::new(wrongHandle, image, first.guard(123, 456).unwrap(), executionProcessBinding::sameProcessInstance), Err(error) if error.kind() == io::ErrorKind::InvalidInput)
            );
            let image = process.pinImage().unwrap();
            let mut scope = executionScope::new(
                process,
                image,
                first.guard(123, 456).unwrap(),
                executionProcessBinding::sameProcessInstance,
            )
            .unwrap();
            let exitedHandle = openProcess(child.0.id()).unwrap();
            let exitedImage = exitedHandle.pinImage().unwrap();
            child.0.kill().unwrap();
            child.0.wait().unwrap();
            assert!(
                matches!(executionScope::new(exitedHandle, exitedImage, first.guard(123, 456).unwrap(), executionProcessBinding::sameProcessInstance), Err(error) if error.kind() == io::ErrorKind::NotFound)
            );
            assert!(scope.check(Ok(&later(&first, 1))).unwrap());
            assert!(scope.isRetired());
        }
        #[test]
        fn executionScopeDetectsImageChangeWithStablePidAndSyntheticExecCount() {
            let first = baseline();
            let mut child = childGuard(
                Command::new("/bin/sh")
                    .args([
                        "-c",
                        "printf 'ready\\n'; read -r unifinetScope; exec /bin/sleep 60",
                    ])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap(),
            );
            let mut ready = String::new();
            std::io::BufReader::new(child.0.stdout.take().unwrap())
                .read_line(&mut ready)
                .unwrap();
            assert_eq!(ready, "ready\n");
            let process = openProcess(child.0.id()).unwrap();
            let identity = process.identity().clone();
            let probe = openProcess(child.0.id()).unwrap();
            let image = process.pinImage().unwrap();
            let oldImage = process.pinImage().unwrap();
            let mut scope = executionScope::new(
                process,
                image,
                first.guard(123, 456).unwrap(),
                executionProcessBinding::sameProcessInstance,
            )
            .unwrap();
            child.0.stdin.take().unwrap().write_all(b"go\n").unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            while probe.image().unwrap().path.file_name() != Some(std::ffi::OsStr::new("sleep")) {
                assert!(
                    Instant::now() < deadline,
                    "Controlled exec did not complete"
                );
                std::thread::yield_now();
            }
            assert_eq!(probe.identity(), &identity);
            assert!(
                matches!(executionScope::new(probe, oldImage, first.guard(123, 456).unwrap(), executionProcessBinding::sameProcessInstance), Err(error) if error.kind() == io::ErrorKind::Interrupted)
            );
            assert!(scope.check(Ok(&later(&first, 1))).unwrap());
            assert!(scope.isRetired());
            child.0.kill().unwrap();
            child.0.wait().unwrap();
        }
        #[test]
        fn executionScopeRetirementUsesExistingGateWithdrawalAndErrorOrdering() {
            use crate::control::flows::{
                flowPolicy, flowPolicyState, flowPolicyUpdate, policyRequest, policyRequestSession,
            };
            let first = baseline();
            let mut scope =
                currentScope(&first, executionProcessBinding::sameProcessInstance).unwrap();
            let mut current = flowPolicyState::default();
            current
                .publish(flowPolicy::new(u64::MAX, &[]).unwrap())
                .unwrap();
            let mut session = policyRequestSession::new([7; 32], b"native", b"scope").unwrap();
            let request = session
                .admit(
                    &policyRequest::new(
                        [7; 32],
                        1,
                        flowPolicyUpdate::revoke { revision: u64::MAX },
                    )
                    .unwrap()
                    .encode()
                    .unwrap(),
                )
                .unwrap();
            assert!(
                !scope
                    .retirePolicy(
                        Ok(&later(&first, 1)),
                        &session.revocationHandle(),
                        &mut current,
                        || panic!("Unchanged scope must not retire")
                    )
                    .unwrap()
            );
            assert!(current.snapshot().is_some());
            let result = scope
                .retirePolicy(
                    Err(io::Error::from_raw_os_error(5)),
                    &session.revocationHandle(),
                    &mut current,
                    || {
                        assert!(session.check(&request, b"native").is_err());
                        Err(io::Error::from_raw_os_error(13))
                    },
                )
                .unwrap_err();
            assert_eq!(result.observationError.unwrap().raw_os_error(), Some(5));
            assert_eq!(result.retirementError.unwrap().raw_os_error(), Some(13));
            assert!(current.snapshot().is_none());
            assert_eq!(current.revision(), u64::MAX);
            assert!(scope.isRetired());
        }
    }
}
