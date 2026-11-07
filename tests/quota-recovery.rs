#![cfg(all(feature = "policyStore", any(target_os = "linux", target_os = "macos")))]
#![allow(non_snake_case, non_camel_case_types)]
use std::{cell::Cell, fs, io, os::unix::fs::DirBuilderExt, path::PathBuf};
use unifinet::{
    control::{
        firewall::{endpointBlock, endpointQuota},
        ledgerStorage::{ledgerFile, openLedgerFile},
        quotaLedger::quotaLedger,
        quotaRecovery::{commitQuotaReservation, quotaRecoveryPhase, recoverQuotaLedger},
    },
    system::socketProtocol,
};
#[allow(non_upper_case_globals)]
const key: [u8; 32] = [42; 32];
#[allow(non_upper_case_globals)]
const epoch: [u8; 16] = [7; 16];
struct fixture {
    path: PathBuf,
    committed: ledgerFile,
    staged: ledgerFile,
}
impl fixture {
    fn new() -> Self {
        #[allow(non_upper_case_globals)]
        static sequence: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "unifinetLedger{}-{}-{}",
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
            committed: openLedgerFile(&path.join("committed")).unwrap(),
            staged: openLedgerFile(&path.join("staged")).unwrap(),
            path,
        }
    }
    fn seed(&mut self) {
        self.committed
            .replace(&initial(), &key, b"committed")
            .unwrap();
    }
    fn recover(&self, revision: u64) -> io::Result<quotaLedger> {
        recoverQuotaLedger(
            &self.committed,
            &self.staged,
            revision,
            &epoch,
            &key,
            b"committed",
            b"staged",
        )
    }
}
impl Drop for fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
fn initial() -> quotaLedger {
    quotaLedger::new(
        epoch,
        1,
        &[endpointQuota {
            endpoint: endpointBlock {
                address: "127.0.0.1".parse().unwrap(),
                port: 443,
                protocol: socketProtocol::tcp,
            },
            budgetBytes: 100,
        }],
    )
    .unwrap()
}
fn failure() -> io::Error {
    io::Error::other("injected failure")
}
#[test]
fn reservationPromotesBeforeGrantAndNeverRefunds() {
    let mut files = fixture::new();
    files.seed();
    let anchor = Cell::new(1);
    let path = files.path.clone();
    let next = commitQuotaReservation(
        &mut files.committed,
        &mut files.staged,
        1,
        &epoch,
        0,
        40,
        &key,
        b"committed",
        b"staged",
        |old, new| {
            assert_eq!((old, new), (1, 2));
            anchor.set(new);
            Ok(())
        },
        |lease| {
            assert_eq!(anchor.get(), 2);
            assert_eq!(lease.rows()[0].allowanceBytes(), 40);
            assert!(path.join("committed/policy").exists());
            let bytes = fs::read(path.join("committed/policy"))?;
            assert_eq!(
                quotaLedger::openSealed(&bytes, &key, b"committed")?.revision(),
                2
            );
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(next.rows()[0].reservedBytes(), 40);
    assert_eq!(files.recover(2).unwrap().rows()[0].reservedBytes(), 40);
    let error = commitQuotaReservation(
        &mut files.committed,
        &mut files.staged,
        2,
        &epoch,
        0,
        60,
        &key,
        b"committed",
        b"staged",
        |_, _| Ok(()),
        |_| Err(failure()),
    )
    .unwrap_err();
    assert_eq!(error.phase, quotaRecoveryPhase::grant);
    assert_eq!(files.recover(3).unwrap().rows()[0].reservedBytes(), 100);
    assert!(files.recover(3).unwrap().reserve(0, 1).is_err());
}
#[test]
fn uncertainAnchorNeverGrantsAndAnchoredStageCannotBeOverwritten() {
    for advanced in [false, true] {
        let mut files = fixture::new();
        files.seed();
        let granted = Cell::new(false);
        let error = commitQuotaReservation(
            &mut files.committed,
            &mut files.staged,
            1,
            &epoch,
            0,
            40,
            &key,
            b"committed",
            b"staged",
            |_, _| Err(failure()),
            |_| {
                granted.set(true);
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(error.phase, quotaRecoveryPhase::anchor);
        assert!(!granted.get());
        let revision = if advanced { 2 } else { 1 };
        assert_eq!(
            files.recover(revision).unwrap().rows()[0].reservedBytes(),
            if advanced { 40 } else { 0 }
        );
        if advanced {
            let error = commitQuotaReservation(
                &mut files.committed,
                &mut files.staged,
                2,
                &epoch,
                0,
                1,
                &key,
                b"committed",
                b"staged",
                |_, _| panic!(),
                |_| panic!(),
            )
            .unwrap_err();
            assert_eq!(error.phase, quotaRecoveryPhase::validation);
            let recovered = files.recover(2).unwrap();
            files
                .committed
                .replace(&recovered, &key, b"committed")
                .unwrap();
            assert_eq!(files.recover(2).unwrap().rows()[0].reservedBytes(), 40);
        }
    }
}
#[test]
fn stagingAndPromotionFailuresNeverReachGrant() {
    for promotion in [false, true] {
        let mut files = fixture::new();
        files.seed();
        if !promotion {
            fs::write(files.path.join("staged/pending"), b"occupied").unwrap();
        }
        let path = files.path.clone();
        let error = commitQuotaReservation(
            &mut files.committed,
            &mut files.staged,
            1,
            &epoch,
            0,
            20,
            &key,
            b"committed",
            b"staged",
            |_, _| {
                if promotion {
                    fs::write(path.join("committed/pending"), b"occupied")?;
                }
                Ok(())
            },
            |_| panic!("grant before durable promotion"),
        )
        .unwrap_err();
        assert_eq!(
            error.phase,
            if promotion {
                quotaRecoveryPhase::promotion
            } else {
                quotaRecoveryPhase::staging
            }
        );
        assert_eq!(
            files.recover(if promotion { 2 } else { 1 }).unwrap().rows()[0].reservedBytes(),
            if promotion { 20 } else { 0 }
        );
    }
}
#[test]
fn recoveryRequiresExactAnchorEpochAndAuthenticatedStaleRecords() {
    let mut files = fixture::new();
    assert!(files.recover(1).is_err());
    files.seed();
    for revision in [0, 2] {
        assert!(files.recover(revision).is_err());
    }
    for wanted in [[0; 16], [8; 16]] {
        assert!(
            recoverQuotaLedger(
                &files.committed,
                &files.staged,
                1,
                &wanted,
                &key,
                b"committed",
                b"staged"
            )
            .is_err()
        );
    }
    assert!(
        recoverQuotaLedger(
            &files.committed,
            &files.staged,
            1,
            &epoch,
            &key,
            b"same",
            b"same"
        )
        .is_err()
    );
    let (reserved, _) = initial().reserve(0, 20).unwrap();
    files.staged.replace(&reserved, &key, b"staged").unwrap();
    assert_eq!(files.recover(1).unwrap().revision(), 1);
    files
        .committed
        .replace(&reserved, &key, b"committed")
        .unwrap();
    assert!(files.recover(1).is_err());
    let (conflicting, _) = initial().reserve(0, 30).unwrap();
    files.staged.replace(&conflicting, &key, b"staged").unwrap();
    assert!(files.recover(2).is_err());
    files.staged.replace(&initial(), &key, b"staged").unwrap();
    let file = files.path.join("staged/policy");
    let mut bytes = fs::read(&file).unwrap();
    bytes[20] ^= 1;
    fs::write(file, bytes).unwrap();
    assert!(files.recover(2).is_err());
}

#[test]
fn changedAnchorDeniesGrantAndLeavesCommittedLedgerUnchanged() {
    let mut files = fixture::new();
    files.seed();
    let authority = Cell::new(3);
    let granted = Cell::new(false);
    let error = commitQuotaReservation(
        &mut files.committed,
        &mut files.staged,
        1,
        &epoch,
        0,
        40,
        &key,
        b"committed",
        b"staged",
        |expected, next| {
            if authority.get() != expected {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "trusted authority changed",
                ));
            }
            authority.set(next);
            Ok(())
        },
        |_| {
            granted.set(true);
            Ok(())
        },
    )
    .unwrap_err();
    assert_eq!(error.phase, quotaRecoveryPhase::anchor);
    assert_eq!(error.error.kind(), io::ErrorKind::WouldBlock);
    assert!(!granted.get());
    assert_eq!(authority.get(), 3);
    let committed = files.committed.read(&key, b"committed").unwrap();
    assert_eq!(committed.revision(), 1);
    assert_eq!(committed.rows()[0].reservedBytes(), 0);
    assert_eq!(
        files.staged.read(&key, b"staged").unwrap().rows()[0].reservedBytes(),
        40
    );
    assert!(files.recover(authority.get()).is_err());
}

#[test]
fn recoveryRejectsAuthenticatedRefundsOrScopeChangesWithinEpoch() {
    let mut files = fixture::new();
    let (booked, _) = initial().reserve(0, 40).unwrap();
    files
        .committed
        .replace(&booked, &key, b"committed")
        .unwrap();
    let mut refunded = initial().encode();
    refunded[12..20].copy_from_slice(&3u64.to_be_bytes());
    files
        .staged
        .replace(&quotaLedger::decode(&refunded).unwrap(), &key, b"staged")
        .unwrap();
    assert!(
        files.recover(3).is_err(),
        "A valid higher-revision record must not refund reservations"
    );
    assert!(
        files.recover(2).is_err(),
        "Even an uncommitted proposal must be consistent with epoch history"
    );
    for (range, value) in [(60..68, 200u64), (68..76, 39u64)] {
        let mut changed = booked.encode();
        changed[12..20].copy_from_slice(&3u64.to_be_bytes());
        changed[range].copy_from_slice(&value.to_be_bytes());
        files
            .staged
            .replace(&quotaLedger::decode(&changed).unwrap(), &key, b"staged")
            .unwrap();
        assert!(files.recover(3).is_err());
    }
    let mut changed = booked.encode();
    changed[12..20].copy_from_slice(&3u64.to_be_bytes());
    changed[42..44].copy_from_slice(&444u16.to_be_bytes());
    files
        .staged
        .replace(&quotaLedger::decode(&changed).unwrap(), &key, b"staged")
        .unwrap();
    assert!(files.recover(3).is_err());
    let (next, _) = booked.reserve(0, 20).unwrap();
    files.staged.replace(&next, &key, b"staged").unwrap();
    assert_eq!(files.recover(3).unwrap(), next);
    files
        .committed
        .replace(&initial(), &key, b"committed")
        .unwrap();
    assert_eq!(
        files.recover(3).unwrap(),
        next,
        "Consistent revision gaps remain recoverable"
    );
}

#[test]
fn promotionRecoversAnchoredReservationWithoutGrantingItAgain() {
    use unifinet::control::quotaRecovery::promoteQuotaLedger;
    let mut files = fixture::new();
    files.seed();
    let (booked, _) = initial().reserve(0, 40).unwrap();
    files.staged.replace(&booked, &key, b"staged").unwrap();
    let granted = Cell::new(false);
    let denied = commitQuotaReservation(
        &mut files.committed,
        &mut files.staged,
        2,
        &epoch,
        0,
        10,
        &key,
        b"committed",
        b"staged",
        |_, _| Ok(()),
        |_| {
            granted.set(true);
            Ok(())
        },
    )
    .unwrap_err();
    assert_eq!(denied.phase, quotaRecoveryPhase::validation);
    assert!(!granted.get());
    fs::write(
        files.path.join("committed/pending"),
        b"unreconciled operation",
    )
    .unwrap();
    let failed = promoteQuotaLedger(
        &mut files.committed,
        &files.staged,
        2,
        &epoch,
        &key,
        b"committed",
        b"staged",
    )
    .unwrap_err();
    assert_eq!(failed.phase, quotaRecoveryPhase::promotion);
    fs::remove_file(files.path.join("committed/pending")).unwrap();
    let recovered = promoteQuotaLedger(
        &mut files.committed,
        &files.staged,
        2,
        &epoch,
        &key,
        b"committed",
        b"staged",
    )
    .unwrap();
    assert_eq!(recovered, booked);
    assert!(!granted.get());
    fs::write(
        files.path.join("committed/pending"),
        b"must not touch during no-op promotion",
    )
    .unwrap();
    assert_eq!(
        promoteQuotaLedger(
            &mut files.committed,
            &files.staged,
            2,
            &epoch,
            &key,
            b"committed",
            b"staged"
        )
        .unwrap(),
        booked
    );
    fs::remove_file(files.path.join("committed/pending")).unwrap();
    let next = commitQuotaReservation(
        &mut files.committed,
        &mut files.staged,
        2,
        &epoch,
        0,
        10,
        &key,
        b"committed",
        b"staged",
        |old, new| {
            assert_eq!((old, new), (2, 3));
            Ok(())
        },
        |lease| {
            assert_eq!(lease.rows()[0].allowanceBytes(), 10);
            granted.set(true);
            Ok(())
        },
    )
    .unwrap();
    assert!(granted.get());
    assert_eq!(next.rows()[0].reservedBytes(), 50);
}

#[test]
fn durableAuthorityRetainsReservationsAfterUncertainGrantAndReopen() {
    use unifinet::control::{quotaRecovery::promoteQuotaLedger, revision::openRevisionFile};
    let mut files = fixture::new();
    files.seed();
    let authorityPath = files.path.join("authority");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&authorityPath)
        .unwrap();
    let mut authority = openRevisionFile(&authorityPath).unwrap();
    authority
        .initialize(&epoch, &[9; 32], b"quota-authority")
        .unwrap();
    // Explicit provisioning pairs the initial ledger with its revision; no grant occurs.
    authority
        .advance(0, 1, &epoch, &[9; 32], b"quota-authority")
        .unwrap();
    let grants = Cell::new(0);
    let error = commitQuotaReservation(
        &mut files.committed,
        &mut files.staged,
        1,
        &epoch,
        0,
        40,
        &key,
        b"committed",
        b"staged",
        |old, next| authority.advance(old, next, &epoch, &[9; 32], b"quota-authority"),
        |lease| {
            assert_eq!(lease.rows()[0].allowanceBytes(), 40);
            grants.set(grants.get() + 1);
            Err(failure())
        },
    )
    .unwrap_err();
    assert_eq!(error.phase, quotaRecoveryPhase::grant);
    assert_eq!(grants.get(), 1);
    drop(authority);
    // Swap in unrelated stores so the fixture keeps owning cleanup while locks are released.
    for name in ["spare-committed", "spare-staged"] {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(files.path.join(name))
            .unwrap();
    }
    drop(std::mem::replace(
        &mut files.committed,
        openLedgerFile(&files.path.join("spare-committed")).unwrap(),
    ));
    drop(std::mem::replace(
        &mut files.staged,
        openLedgerFile(&files.path.join("spare-staged")).unwrap(),
    ));
    files.committed = openLedgerFile(&files.path.join("committed")).unwrap();
    files.staged = openLedgerFile(&files.path.join("staged")).unwrap();
    let mut authority = openRevisionFile(&authorityPath).unwrap();
    let revision = authority
        .read(&epoch, &[9; 32], b"quota-authority")
        .unwrap();
    assert_eq!(revision, 2);
    let recovered = promoteQuotaLedger(
        &mut files.committed,
        &files.staged,
        revision,
        &epoch,
        &key,
        b"committed",
        b"staged",
    )
    .unwrap();
    assert_eq!(recovered.rows()[0].reservedBytes(), 40);
    assert_eq!(
        grants.get(),
        1,
        "Recovery cannot reconstruct or grant the old lease"
    );
    let rejected = commitQuotaReservation(
        &mut files.committed,
        &mut files.staged,
        revision,
        &epoch,
        0,
        61,
        &key,
        b"committed",
        b"staged",
        |_, _| panic!("Overspend must not advance authority"),
        |_| panic!("Overspend must not grant"),
    )
    .unwrap_err();
    assert_eq!(rejected.phase, quotaRecoveryPhase::validation);
    let next = commitQuotaReservation(
        &mut files.committed,
        &mut files.staged,
        revision,
        &epoch,
        0,
        60,
        &key,
        b"committed",
        b"staged",
        |old, next| authority.advance(old, next, &epoch, &[9; 32], b"quota-authority"),
        |lease| {
            assert_eq!(lease.rows()[0].allowanceBytes(), 60);
            grants.set(grants.get() + 1);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(next.rows()[0].reservedBytes(), 100);
    assert_eq!(grants.get(), 2);
    assert_eq!(
        authority
            .read(&epoch, &[9; 32], b"quota-authority")
            .unwrap(),
        3
    );
}
