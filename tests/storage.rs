#![cfg(all(feature = "policyStore", any(target_os = "linux", target_os = "macos")))]
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    fs, io,
    os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
    path::PathBuf,
};
use unifinet::control::{
    flows::flowPolicyUpdate,
    storage::{openPolicyFile, policyWriteError},
};
struct fixture(PathBuf);
impl fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "unifinetStore{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}
impl Drop for fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[allow(non_upper_case_globals)]
const key: [u8; 32] = [41; 32];
#[test]
fn encryptedRestartAndExclusiveWriter() {
    let directory = fixture::new();
    let mut file = openPolicyFile(&directory.0).unwrap();
    assert_eq!(
        openPolicyFile(&directory.0).err().unwrap().kind(),
        io::ErrorKind::WouldBlock
    );
    file.replace(
        &flowPolicyUpdate::revoke { revision: 17 },
        &key,
        b"authority",
    )
    .unwrap();
    assert_eq!(
        fs::metadata(directory.0.join("policy"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    drop(file);
    let file = openPolicyFile(&directory.0).unwrap();
    assert_eq!(file.read(&key, b"authority").unwrap().revision(), 17);
    assert!(file.read(&[42; 32], b"authority").is_err());
    assert!(file.read(&key, b"other").is_err());
    assert!(!directory.0.join("pending").exists());
}
#[test]
fn pendingIsPreservedAndLockReplacementRejected() {
    let directory = fixture::new();
    let mut file = openPolicyFile(&directory.0).unwrap();
    fs::write(directory.0.join("pending"), b"reconcile me").unwrap();
    let error = file
        .replace(
            &flowPolicyUpdate::revoke { revision: 1 },
            &key,
            b"authority",
        )
        .unwrap_err();
    let detail = error
        .get_ref()
        .unwrap()
        .downcast_ref::<policyWriteError>()
        .unwrap();
    assert!(!detail.replacementMayBeVisible);
    assert_eq!(
        fs::read(directory.0.join("pending")).unwrap(),
        b"reconcile me"
    );
    fs::remove_file(directory.0.join("lock")).unwrap();
    assert!(file.read(&key, b"authority").is_err());
}
#[test]
fn unsafePathsAndPermissionsRejected() {
    let directory = fixture::new();
    assert!(openPolicyFile(std::path::Path::new("relative")).is_err());
    fs::set_permissions(&directory.0, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(openPolicyFile(&directory.0).is_err());
    fs::set_permissions(&directory.0, fs::Permissions::from_mode(0o700)).unwrap();
    let alias = fixture::new();
    symlink(&directory.0, alias.0.join("alias")).unwrap();
    assert!(openPolicyFile(&alias.0.join("alias")).is_err());
    let trailingAlias = format!("{}/", alias.0.join("alias").display());
    assert!(openPolicyFile(std::path::Path::new(&trailingAlias)).is_err());
    let mut file = openPolicyFile(&directory.0).unwrap();
    fs::write(alias.0.join("target"), b"unchanged").unwrap();
    symlink(alias.0.join("target"), directory.0.join("policy")).unwrap();
    assert!(file.read(&key, b"authority").is_err());
    assert!(
        file.replace(
            &flowPolicyUpdate::revoke { revision: 1 },
            &key,
            b"authority"
        )
        .is_err()
    );
    assert_eq!(fs::read(alias.0.join("target")).unwrap(), b"unchanged");
    fs::remove_file(directory.0.join("policy")).unwrap();
    fs::hard_link(alias.0.join("target"), directory.0.join("policy")).unwrap();
    assert!(file.read(&key, b"authority").is_err());
}
#[test]
fn directoryHandleRemainsPinnedAndTamperingFails() {
    let directory = fixture::new();
    let outer = fixture::new();
    let mut file = openPolicyFile(&directory.0).unwrap();
    let moved = outer.0.join("moved");
    fs::rename(&directory.0, &moved).unwrap();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory.0)
        .unwrap();
    file.replace(
        &flowPolicyUpdate::revoke { revision: 2 },
        &key,
        b"authority",
    )
    .unwrap();
    assert!(!directory.0.join("policy").exists());
    assert_eq!(file.read(&key, b"authority").unwrap().revision(), 2);
    let path = moved.join("policy");
    let mut bytes = fs::read(&path).unwrap();
    bytes[20] ^= 1;
    fs::write(&path, &bytes).unwrap();
    assert!(file.read(&key, b"authority").is_err());
    fs::write(path, vec![0; 5682]).unwrap();
    assert!(file.read(&key, b"authority").is_err());
}

#[test]
fn fifoNeverBlocksAndInvalidBindingPreservesCheckpoint() {
    use std::os::unix::ffi::OsStrExt;
    let directory = fixture::new();
    let mut file = openPolicyFile(&directory.0).unwrap();
    let fifo = std::ffi::CString::new(directory.0.join("policy").as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    assert!(file.read(&key, b"authority").is_err());
    assert!(
        file.replace(
            &flowPolicyUpdate::revoke { revision: 3 },
            &key,
            b"authority"
        )
        .is_err()
    );
    fs::remove_file(directory.0.join("policy")).unwrap();
    file.replace(
        &flowPolicyUpdate::revoke { revision: 3 },
        &key,
        b"authority",
    )
    .unwrap();
    let original = fs::read(directory.0.join("policy")).unwrap();
    assert!(
        file.replace(&flowPolicyUpdate::revoke { revision: 4 }, &key, b"")
            .is_err()
    );
    assert_eq!(fs::read(directory.0.join("policy")).unwrap(), original);
    assert_eq!(file.read(&key, b"authority").unwrap().revision(), 3);
}

#[test]
fn publishedRulesAndRevocationSurviveReopenWithIndependentAnchor() {
    use unifinet::control::flows::{flowPolicy, flowPolicyState};
    let directory = fixture::new();
    let mut file = openPolicyFile(&directory.0).unwrap();
    let published = flowPolicyUpdate::publish {
        policy: flowPolicy::new(7, &[]).unwrap(),
    };
    file.replace(&published, &key, b"scope").unwrap();
    drop(file);
    let mut file = openPolicyFile(&directory.0).unwrap();
    let restored = flowPolicyState::recover(file.read(&key, b"scope").unwrap(), 7).unwrap();
    assert!(restored.snapshot().is_some());
    assert!(flowPolicyState::recover(file.read(&key, b"scope").unwrap(), 6).is_err());
    file.replace(&flowPolicyUpdate::revoke { revision: 8 }, &key, b"scope")
        .unwrap();
    drop(file);
    let file = openPolicyFile(&directory.0).unwrap();
    let restored = flowPolicyState::recover(file.read(&key, b"scope").unwrap(), 8).unwrap();
    assert!(restored.snapshot().is_none());
    assert_eq!(restored.revision(), 8);
}

#[test]
fn guardedApplyRejectsMissingMismatchedAndReplayedRevisions() {
    let directory = fixture::new();
    let mut file = openPolicyFile(&directory.0).unwrap();
    assert!(
        file.apply(flowPolicyUpdate::revoke { revision: 2 }, 1, &key, b"scope")
            .is_err()
    );
    assert!(!directory.0.join("policy").exists());
    let state = file
        .apply(flowPolicyUpdate::revoke { revision: 1 }, 0, &key, b"scope")
        .unwrap();
    assert_eq!(state.revision(), 1);
    let original = fs::read(directory.0.join("policy")).unwrap();
    for trusted in [0, 2] {
        assert!(
            file.apply(
                flowPolicyUpdate::revoke { revision: 2 },
                trusted,
                &key,
                b"scope"
            )
            .is_err()
        );
        assert_eq!(fs::read(directory.0.join("policy")).unwrap(), original);
    }
    assert!(
        file.apply(
            flowPolicyUpdate::revoke { revision: 2 },
            1,
            &[0; 32],
            b"scope"
        )
        .is_err()
    );
    assert_eq!(fs::read(directory.0.join("policy")).unwrap(), original);
    let state = file
        .apply(flowPolicyUpdate::revoke { revision: 2 }, 1, &key, b"scope")
        .unwrap();
    assert_eq!(state.revision(), 2);
    let finalBytes = fs::read(directory.0.join("policy")).unwrap();
    assert!(
        file.apply(flowPolicyUpdate::revoke { revision: 1 }, 2, &key, b"scope")
            .is_err()
    );
    assert_eq!(fs::read(directory.0.join("policy")).unwrap(), finalBytes);
}
