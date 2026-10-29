#![cfg(all(feature = "policyStore", any(target_os = "linux", target_os = "macos")))]
#![allow(non_snake_case, non_camel_case_types)]
use std::{cell::Cell, fs, io, os::unix::fs::DirBuilderExt, path::PathBuf};
use unifinet::control::{
    flows::flowPolicyUpdate,
    recovery::{commitPolicy, policyRecoveryPhase, restorePolicy},
    storage::{openPolicyFile, policyFile, recoverPolicyState},
};
struct fixture {
    path: PathBuf,
    committed: policyFile,
    staged: policyFile,
}
impl fixture {
    fn new() -> Self {
        #[allow(non_upper_case_globals)]
        static sequence: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "unifinetRecovery{}-{}-{}",
            std::process::id(),
            sequence.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        for name in ["committed", "staged"] {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(path.join(name))
                .unwrap();
        }
        Self {
            committed: openPolicyFile(&path.join("committed")).unwrap(),
            staged: openPolicyFile(&path.join("staged")).unwrap(),
            path,
        }
    }
    fn seed(&mut self, revision: u64) {
        self.committed
            .replace(
                &flowPolicyUpdate::revoke { revision },
                &[42; 32],
                b"committed",
            )
            .unwrap();
    }
}
impl Drop for fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
fn failure() -> io::Error {
    io::Error::other("injected interruption")
}
#[test]
fn bootstrapOrdersEffectsAndNeverRetriesAnUncertainAnchor() {
    for advanceBeforeFailure in [false, true] {
        let mut files = fixture::new();
        let anchor = Cell::new(0);
        let installed = Cell::new(false);
        let error = commitPolicy(
            &mut files.committed,
            &mut files.staged,
            flowPolicyUpdate::revoke { revision: 1 },
            0,
            &[42; 32],
            b"committed",
            b"staged",
            |old, new| {
                assert_eq!((old, new), (0, 1));
                if advanceBeforeFailure {
                    anchor.set(new);
                }
                Err(failure())
            },
            |_| {
                installed.set(true);
                Ok(())
            },
        )
        .err()
        .unwrap();
        assert_eq!(error.phase, policyRecoveryPhase::anchor);
        assert!(!installed.get());
        assert_eq!(
            files.staged.read(&[42; 32], b"staged").unwrap().revision(),
            1
        );
        assert!(!files.path.join("committed/policy").exists());
        if advanceBeforeFailure {
            let state = restorePolicy(
                &mut files.committed,
                &mut files.staged,
                anchor.get(),
                &[42; 32],
                b"committed",
                b"staged",
                |update| {
                    installed.set(true);
                    assert_eq!(update.revision(), 1);
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(state.revision(), 1);
            assert!(installed.get());
        }
    }
}
#[test]
fn stagedAnchorMustBeRestoredBeforeAnotherPublication() {
    let mut files = fixture::new();
    files.seed(1);
    files
        .staged
        .replace(
            &flowPolicyUpdate::revoke { revision: 2 },
            &[42; 32],
            b"staged",
        )
        .unwrap();
    let error = commitPolicy(
        &mut files.committed,
        &mut files.staged,
        flowPolicyUpdate::revoke { revision: 3 },
        2,
        &[42; 32],
        b"committed",
        b"staged",
        |_, _| panic!("anchor called"),
        |_| panic!("install called"),
    )
    .err()
    .unwrap();
    assert_eq!(error.phase, policyRecoveryPhase::validation);
    assert_eq!(
        recoverPolicyState(
            &files.committed,
            &files.staged,
            2,
            &[42; 32],
            b"committed",
            b"staged"
        )
        .unwrap()
        .revision(),
        2
    );
    restorePolicy(
        &mut files.committed,
        &mut files.staged,
        2,
        &[42; 32],
        b"committed",
        b"staged",
        |_| Ok(()),
    )
    .unwrap();
    let error = commitPolicy(
        &mut files.committed,
        &mut files.staged,
        flowPolicyUpdate::revoke { revision: 3 },
        2,
        &[42; 32],
        b"committed",
        b"staged",
        |_, _| Err(failure()),
        |_| panic!("install called"),
    )
    .err()
    .unwrap();
    assert_eq!(error.phase, policyRecoveryPhase::anchor);
    assert_eq!(
        recoverPolicyState(
            &files.committed,
            &files.staged,
            2,
            &[42; 32],
            b"committed",
            b"staged"
        )
        .unwrap()
        .revision(),
        2
    );
}
#[test]
fn installationAndPromotionFailuresPreserveRecoveryEvidence() {
    for promotionFailure in [false, true] {
        let mut files = fixture::new();
        files.seed(1);
        let anchor = Cell::new(1);
        let native = Cell::new(1);
        let pending = files.path.join("committed/pending");
        let error = commitPolicy(
            &mut files.committed,
            &mut files.staged,
            flowPolicyUpdate::revoke { revision: 2 },
            1,
            &[42; 32],
            b"committed",
            b"staged",
            |old, new| {
                assert_eq!(anchor.get(), old);
                anchor.set(new);
                Ok(())
            },
            |update| {
                assert_eq!(anchor.get(), 2);
                native.set(update.revision());
                if promotionFailure {
                    fs::write(&pending, b"preserve").unwrap();
                    Ok(())
                } else {
                    Err(failure())
                }
            },
        )
        .err()
        .unwrap();
        assert_eq!(
            error.phase,
            if promotionFailure {
                policyRecoveryPhase::promotion
            } else {
                policyRecoveryPhase::installation
            }
        );
        assert_eq!(native.get(), 2);
        assert_eq!(
            recoverPolicyState(
                &files.committed,
                &files.staged,
                anchor.get(),
                &[42; 32],
                b"committed",
                b"staged"
            )
            .unwrap()
            .revision(),
            2
        );
        if promotionFailure {
            assert_eq!(fs::read(&pending).unwrap(), b"preserve");
            fs::remove_file(&pending).unwrap();
        }
        restorePolicy(
            &mut files.committed,
            &mut files.staged,
            anchor.get(),
            &[42; 32],
            b"committed",
            b"staged",
            |update| {
                native.set(update.revision());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            files
                .committed
                .read(&[42; 32], b"committed")
                .unwrap()
                .revision(),
            2
        );
    }
}
#[test]
fn validationAndStagingFailureCannotReachAnchorOrNative() {
    let mut files = fixture::new();
    files.seed(1);
    for revision in [0, 1] {
        let error = commitPolicy(
            &mut files.committed,
            &mut files.staged,
            flowPolicyUpdate::revoke { revision },
            1,
            &[42; 32],
            b"committed",
            b"staged",
            |_, _| panic!("anchor called"),
            |_| panic!("install called"),
        )
        .err()
        .unwrap();
        assert_eq!(error.phase, policyRecoveryPhase::validation);
    }
    fs::write(files.path.join("staged/pending"), b"preserve").unwrap();
    let error = commitPolicy(
        &mut files.committed,
        &mut files.staged,
        flowPolicyUpdate::revoke { revision: 2 },
        1,
        &[42; 32],
        b"committed",
        b"staged",
        |_, _| panic!("anchor called"),
        |_| panic!("install called"),
    )
    .err()
    .unwrap();
    assert_eq!(error.phase, policyRecoveryPhase::staging);
    assert_eq!(
        files
            .committed
            .read(&[42; 32], b"committed")
            .unwrap()
            .revision(),
        1
    );
}

#[test]
fn successfulPublicationAndInvalidInputsStayBounded() {
    use unifinet::control::flows::flowPolicy;
    let mut files = fixture::new();
    for binding in [Vec::new(), vec![1; 4097]] {
        let error = commitPolicy(
            &mut files.committed,
            &mut files.staged,
            flowPolicyUpdate::revoke { revision: 1 },
            0,
            &[42; 32],
            &binding,
            b"staged",
            |_, _| panic!("anchor called"),
            |_| panic!("install called"),
        )
        .err()
        .unwrap();
        assert_eq!(error.phase, policyRecoveryPhase::validation);
        assert!(!files.path.join("staged/policy").exists());
    }
    let anchor = Cell::new(0);
    let state = commitPolicy(
        &mut files.committed,
        &mut files.staged,
        flowPolicyUpdate::publish {
            policy: flowPolicy::new(1, &[]).unwrap(),
        },
        0,
        &[42; 32],
        b"committed",
        b"staged",
        |old, new| {
            assert_eq!(anchor.get(), old);
            anchor.set(new);
            Ok(())
        },
        |update| {
            assert!(matches!(update, flowPolicyUpdate::publish { .. }));
            assert_eq!(anchor.get(), 1);
            Ok(())
        },
    )
    .unwrap();
    assert!(state.snapshot().is_some());
    assert_eq!(
        files
            .committed
            .read(&[42; 32], b"committed")
            .unwrap()
            .revision(),
        1
    );
    files.seed(u64::MAX);
    files
        .staged
        .replace(
            &flowPolicyUpdate::revoke { revision: u64::MAX },
            &[42; 32],
            b"staged",
        )
        .unwrap();
    assert!(
        commitPolicy(
            &mut files.committed,
            &mut files.staged,
            flowPolicyUpdate::revoke { revision: u64::MAX },
            u64::MAX,
            &[42; 32],
            b"committed",
            b"staged",
            |_, _| panic!("anchor called"),
            |_| panic!("install called")
        )
        .is_err()
    );
}
#[test]
fn unanchoredBootstrapProposalNeedsExplicitHostReconciliation() {
    let mut files = fixture::new();
    files
        .staged
        .replace(
            &flowPolicyUpdate::revoke { revision: 1 },
            &[42; 32],
            b"staged",
        )
        .unwrap();
    assert!(
        commitPolicy(
            &mut files.committed,
            &mut files.staged,
            flowPolicyUpdate::revoke { revision: 2 },
            0,
            &[42; 32],
            b"committed",
            b"staged",
            |_, _| panic!("anchor called"),
            |_| panic!("install called")
        )
        .is_err()
    );
    assert!(
        restorePolicy(
            &mut files.committed,
            &mut files.staged,
            0,
            &[42; 32],
            b"committed",
            b"staged",
            |_| panic!("install called")
        )
        .is_err()
    );
    assert_eq!(
        files.staged.read(&[42; 32], b"staged").unwrap().revision(),
        1
    );
}

#[cfg(feature = "hostPolicy")]
mod approvedRequests {
    use super::*;
    use std::time::Duration;
    use unifinet::control::{
        flows::{flowPolicy, flowPolicyState, policyRequest, policyRequestSession, policyTicket},
        recovery::commitApprovedRequest,
    };
    fn prepare(
        session: &mut policyRequestSession,
        state: &flowPolicyState,
        id: u64,
        revision: u64,
    ) -> (policyRequest, policyTicket) {
        let bytes = policyRequest::new(
            [1; 32],
            id,
            flowPolicyUpdate::publish {
                policy: flowPolicy::new(revision, &[]).unwrap(),
            },
        )
        .unwrap()
        .encode()
        .unwrap();
        let request = session.admit(&bytes).unwrap();
        let ticket = session
            .approve(&request, b"nativePeer", state, Duration::from_secs(30))
            .unwrap();
        (request, ticket)
    }
    fn session() -> policyRequestSession {
        policyRequestSession::new([1; 32], b"nativePeer", b"isolatedProof").unwrap()
    }
    #[test]
    fn approvedPublicationOrdersDurableEffectsBeforeMemory() {
        let mut files = fixture::new();
        let mut gate = session();
        let mut state = flowPolicyState::default();
        let (request, ticket) = prepare(&mut gate, &state, 1, 1);
        let anchor = Cell::new(0);
        let native = Cell::new(0);
        let stagedPath = files.path.join("staged/policy");
        commitApprovedRequest(
            &mut gate,
            request,
            &ticket,
            b"nativePeer",
            &mut state,
            &mut files.committed,
            &mut files.staged,
            &[42; 32],
            b"committed",
            b"staged",
            |old, new| {
                assert!(stagedPath.exists());
                assert_eq!(anchor.get(), old);
                assert_eq!(native.get(), 0);
                anchor.set(new);
                Ok(())
            },
            |update| {
                assert_eq!(anchor.get(), update.revision());
                native.set(update.revision());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!((state.revision(), anchor.get(), native.get()), (1, 1, 1));
        assert!(state.snapshot().is_some());
        assert_eq!(
            files
                .committed
                .read(&[42; 32], b"committed")
                .unwrap()
                .revision(),
            1
        );
    }
    #[test]
    fn deniedRequestHasNoDurableOrNativeEffects() {
        let mut files = fixture::new();
        let mut gate = session();
        let mut state = flowPolicyState::default();
        let (request, ticket) = prepare(&mut gate, &state, 1, 1);
        let error = commitApprovedRequest(
            &mut gate,
            request,
            &ticket,
            b"otherNativePeer",
            &mut state,
            &mut files.committed,
            &mut files.staged,
            &[42; 32],
            b"committed",
            b"staged",
            |_, _| panic!("denial advanced anchor"),
            |_| panic!("denial installed native policy"),
        )
        .unwrap_err();
        assert_eq!(error.phase, policyRecoveryPhase::validation);
        assert_eq!(state.revision(), 0);
        assert!(!files.path.join("staged/policy").exists());
        assert!(!files.path.join("committed/policy").exists());
        assert!(
            gate.admit(
                &policyRequest::new([1; 32], 2, flowPolicyUpdate::revoke { revision: 2 })
                    .unwrap()
                    .encode()
                    .unwrap()
            )
            .is_err()
        );
    }
    #[test]
    fn interruptedCommitsCloseAdmissionAndWithdrawMemoryUntilRecovery() {
        for phase in [
            policyRecoveryPhase::validation,
            policyRecoveryPhase::staging,
            policyRecoveryPhase::anchor,
            policyRecoveryPhase::installation,
            policyRecoveryPhase::promotion,
        ] {
            let mut files = fixture::new();
            let mut gate = session();
            let mut state = flowPolicyState::default();
            state.publish(flowPolicy::new(1, &[]).unwrap()).unwrap();
            files
                .committed
                .replace(&state.checkpoint().unwrap(), &[42; 32], b"committed")
                .unwrap();
            let (request, ticket) = prepare(&mut gate, &state, 1, 2);
            let anchor = Cell::new(1);
            let native = Cell::new(1);
            let pending = files.path.join("committed/pending");
            if phase == policyRecoveryPhase::staging {
                fs::create_dir(files.path.join("staged/pending")).unwrap();
            }
            let error = commitApprovedRequest(
                &mut gate,
                request,
                &ticket,
                b"nativePeer",
                &mut state,
                &mut files.committed,
                &mut files.staged,
                &[42; 32],
                b"committed",
                if phase == policyRecoveryPhase::validation {
                    b"committed"
                } else {
                    b"staged"
                },
                |old, new| {
                    assert_eq!(anchor.get(), old);
                    anchor.set(new);
                    if phase == policyRecoveryPhase::anchor {
                        return Err(failure());
                    }
                    Ok(())
                },
                |update| {
                    native.set(update.revision());
                    if phase == policyRecoveryPhase::installation {
                        return Err(failure());
                    }
                    if phase == policyRecoveryPhase::promotion {
                        fs::create_dir(&pending).unwrap();
                    }
                    Ok(())
                },
            )
            .unwrap_err();
            assert_eq!(error.phase, phase);
            assert_eq!(state.revision(), 1);
            assert_eq!(
                state.snapshot().is_some(),
                phase == policyRecoveryPhase::validation
            );
            assert!(
                gate.admit(
                    &policyRequest::new([1; 32], 2, flowPolicyUpdate::revoke { revision: 3 })
                        .unwrap()
                        .encode()
                        .unwrap()
                )
                .is_err()
            );
            if phase == policyRecoveryPhase::promotion {
                fs::remove_dir(&pending).unwrap();
            }
            if anchor.get() == 2 {
                state = restorePolicy(
                    &mut files.committed,
                    &mut files.staged,
                    anchor.get(),
                    &[42; 32],
                    b"committed",
                    b"staged",
                    |update| {
                        native.set(update.revision());
                        Ok(())
                    },
                )
                .unwrap();
                assert_eq!((state.revision(), native.get()), (2, 2));
                assert!(state.snapshot().is_some());
            } else {
                assert_eq!((anchor.get(), native.get()), (1, 1));
            }
        }
    }
}

#[test]
fn publishedRestorationWithdrawsBeforeInstallAndRejectsOlderAnchor() {
    use unifinet::control::{
        flows::{flowPolicy, flowPolicyState},
        recovery::restorePublishedPolicy,
    };
    let mut files = fixture::new();
    files
        .committed
        .replace(
            &flowPolicyUpdate::publish {
                policy: flowPolicy::new(2, &[]).unwrap(),
            },
            &[42; 32],
            b"committed",
        )
        .unwrap();
    let mut state = flowPolicyState::default();
    state.publish(flowPolicy::new(2, &[]).unwrap()).unwrap();
    for anchor in [1, 2] {
        state = flowPolicyState::default();
        state.publish(flowPolicy::new(2, &[]).unwrap()).unwrap();
        let installed = Cell::new(false);
        let error = restorePublishedPolicy(
            &mut state,
            &mut files.committed,
            &mut files.staged,
            anchor,
            &[42; 32],
            b"committed",
            b"staged",
            |_| {
                installed.set(true);
                Err(failure())
            },
        )
        .unwrap_err();
        assert_eq!(installed.get(), anchor == 2);
        assert_eq!(
            error.phase,
            if anchor == 1 {
                policyRecoveryPhase::validation
            } else {
                policyRecoveryPhase::installation
            }
        );
        assert_eq!(state.revision(), 2);
        assert!(state.snapshot().is_none());
    }
    restorePublishedPolicy(
        &mut state,
        &mut files.committed,
        &mut files.staged,
        2,
        &[42; 32],
        b"committed",
        b"staged",
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(state.revision(), 2);
    assert!(state.snapshot().is_some());
}

#[test]
fn revisionCustodySurvivesReopenAndRefusesResetOrWrongAuthority() {
    use unifinet::control::revision::openRevisionFile;
    let files = fixture::new();
    let path = files.path.join("authority");
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let mut authority = openRevisionFile(&path).unwrap();
    let epoch = [7; 16];
    let key = [9; 32];
    let binding = b"independent-test-authority";
    assert!(openRevisionFile(&path).is_err());
    assert_eq!(
        authority.read(&epoch, &key, binding).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert!(authority.advance(0, 1, &epoch, &key, binding).is_err());
    assert!(authority.initialize(&[0; 16], &key, binding).is_err());
    authority.initialize(&epoch, &key, binding).unwrap();
    assert_eq!(fs::metadata(path.join("policy")).unwrap().len(), 57);
    assert_eq!(authority.read(&epoch, &key, binding).unwrap(), 0);
    assert!(authority.initialize(&epoch, &key, binding).is_err());
    assert!(authority.advance(0, 0, &epoch, &key, binding).is_err());
    authority.advance(0, 8, &epoch, &key, binding).unwrap();
    assert!(authority.advance(0, 9, &epoch, &key, binding).is_err());
    assert!(authority.read(&[8; 16], &key, binding).is_err());
    assert!(authority.read(&epoch, &[10; 32], binding).is_err());
    assert!(authority.read(&epoch, &key, b"other-scope").is_err());
    drop(authority);
    let mut authority = reopenRevisionAfterDrop(&path);
    assert_eq!(authority.read(&epoch, &key, binding).unwrap(), 8);
    authority
        .advance(8, u64::MAX, &epoch, &key, binding)
        .unwrap();
    assert!(
        authority
            .advance(u64::MAX, 0, &epoch, &key, binding)
            .is_err()
    );
    let mut bytes = fs::read(path.join("policy")).unwrap();
    bytes[56] ^= 1;
    fs::write(path.join("policy"), bytes).unwrap();
    assert!(authority.read(&epoch, &key, binding).is_err());
    assert!(authority.initialize(&epoch, &key, binding).is_err());
}

fn reopenRevisionAfterDrop(path: &std::path::Path) -> unifinet::control::revision::revisionFile {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        match unifinet::control::revision::openRevisionFile(path) {
            Ok(authority) => return authority,
            // A concurrent fork can hold the CLOEXEC lock descriptor until its exec completes.
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(1))
            }
            Err(error) => {
                panic!("Revision custody did not become available after owner drop: {error}")
            }
        }
    }
}
#[test]
fn policyCommitUsesReopenedRevisionCustody() {
    use unifinet::control::revision::openRevisionFile;
    let mut files = fixture::new();
    let path = files.path.join("authority");
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let mut authority = openRevisionFile(&path).unwrap();
    authority
        .initialize(&[7; 16], &[9; 32], b"authority")
        .unwrap();
    let state = commitPolicy(
        &mut files.committed,
        &mut files.staged,
        flowPolicyUpdate::revoke { revision: 1 },
        0,
        &[42; 32],
        b"committed",
        b"staged",
        |old, next| authority.advance(old, next, &[7; 16], &[9; 32], b"authority"),
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(state.revision(), 1);
    drop(authority);
    let authority = reopenRevisionAfterDrop(&path);
    let anchor = authority.read(&[7; 16], &[9; 32], b"authority").unwrap();
    let state = restorePolicy(
        &mut files.committed,
        &mut files.staged,
        anchor,
        &[42; 32],
        b"committed",
        b"staged",
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(state.revision(), 1);
}

#[test]
fn processExitAfterAnchorRecoversWithoutResettingRevision() {
    use std::{
        process::Command,
        thread,
        time::{Duration, Instant},
    };
    use unifinet::control::revision::openRevisionFile;
    if let Some(path) = std::env::var_os("UNIFINET_REVISION_EXIT_PATH") {
        let path = PathBuf::from(path);
        let afterInstall = std::env::var_os("UNIFINET_REVISION_EXIT_INSTALLED").is_some();
        let mut committed = openPolicyFile(&path.join("committed")).unwrap();
        let mut staged = openPolicyFile(&path.join("staged")).unwrap();
        let mut authority = openRevisionFile(&path.join("authority")).unwrap();
        authority
            .initialize(&[7; 16], &[9; 32], b"authority")
            .unwrap();
        let _ = commitPolicy(
            &mut committed,
            &mut staged,
            flowPolicyUpdate::revoke { revision: 1 },
            0,
            &[42; 32],
            b"committed",
            b"staged",
            |old, next| {
                authority.advance(old, next, &[7; 16], &[9; 32], b"authority")?;
                if !afterInstall {
                    std::process::exit(77);
                }
                Ok(())
            },
            |_| {
                // This marker simulates native acknowledgement, not real enforcement.
                fs::write(path.join("installed"), b"1")?;
                std::process::exit(77);
            },
        );
        panic!("Child did not exit at the selected boundary");
    }
    let files = fixture::new();
    for afterInstall in [false, true] {
        let path = files.path.join(if afterInstall {
            "after-install"
        } else {
            "after-anchor"
        });
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        for name in ["committed", "staged", "authority"] {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(path.join(name))
                .unwrap();
        }
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "processExitAfterAnchorRecoversWithoutResettingRevision",
                "--nocapture",
            ])
            .env("UNIFINET_REVISION_EXIT_PATH", &path)
            .env_remove("UNIFINET_REVISION_EXIT_INSTALLED");
        if afterInstall {
            command.env("UNIFINET_REVISION_EXIT_INSTALLED", "1");
        }
        let mut child = command.spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("Revision child exceeded deadline");
            }
            thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(status.code(), Some(77));
        assert_eq!(path.join("installed").exists(), afterInstall);
        let mut authority = openRevisionFile(&path.join("authority")).unwrap();
        let anchor = authority.read(&[7; 16], &[9; 32], b"authority").unwrap();
        assert_eq!(anchor, 1);
        assert!(
            authority
                .initialize(&[7; 16], &[9; 32], b"authority")
                .is_err()
        );
        assert!(!path.join("committed/policy").exists());
        let mut committed = openPolicyFile(&path.join("committed")).unwrap();
        let mut staged = openPolicyFile(&path.join("staged")).unwrap();
        let mut installs = 0;
        let state = restorePolicy(
            &mut committed,
            &mut staged,
            anchor,
            &[42; 32],
            b"committed",
            b"staged",
            |update| {
                assert_eq!(update.revision(), anchor);
                installs += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(installs, 1);
        assert_eq!(state.revision(), anchor);
        assert_eq!(
            committed.read(&[42; 32], b"committed").unwrap().revision(),
            anchor
        );
        assert!(
            authority
                .advance(0, 2, &[7; 16], &[9; 32], b"authority")
                .is_err()
        );
    }
}
