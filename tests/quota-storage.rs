#![cfg(all(feature = "policyStore", any(target_os = "linux", target_os = "macos")))]
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    fs, io,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
};
use unifinet::{
    control::{
        firewall::{endpointBlock, quotaUsage},
        quotaRecord::{quotaCheckpoint, quotaContinuity},
        quotaStorage::openQuotaFile,
        storage::{openPolicyFile, policyWriteError},
    },
    system::socketProtocol,
};
struct fixture(PathBuf);
impl fixture {
    fn new() -> Self {
        #[allow(non_upper_case_globals)]
        static sequence: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "unifinetQuotaStore{}-{}-{}",
            std::process::id(),
            sequence.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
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
fn checkpoint(revision: u64, count: usize, continuity: quotaContinuity) -> quotaCheckpoint {
    let rows = (0..count)
        .map(|index| quotaUsage {
            endpoint: endpointBlock {
                address: "127.0.0.1".parse().unwrap(),
                port: (index + 1) as u16,
                protocol: socketProtocol::udp,
            },
            budgetBytes: 1024,
            usedBytes: index as u64,
        })
        .collect::<Vec<_>>();
    quotaCheckpoint::new(revision, &rows, continuity).unwrap()
}
#[test]
fn maximumEncryptedEvidenceKeepsRevisionAndGap() {
    let directory = fixture::new();
    let mut file = openQuotaFile(&directory.0).unwrap();
    let key = [71; 32];
    let record = checkpoint(19, 256, quotaContinuity::gap);
    file.replace(&record, &key, b"quota").unwrap();
    let bytes = fs::read(directory.0.join("policy")).unwrap();
    assert_eq!(bytes.len(), 9269);
    assert_ne!(&bytes[..4], b"UNFQ");
    assert_eq!(file.read(&key, b"quota", 19).unwrap(), record);
    assert_eq!(
        file.read(&key, b"quota", 19)
            .unwrap()
            .remainingAllowance(0)
            .unwrap(),
        None
    );
    assert!(file.read(&[72; 32], b"quota", 19).is_err());
    assert!(file.read(&key, b"other", 19).is_err());
    for revision in [0, 18, 20] {
        assert!(file.read(&key, b"quota", revision).is_err());
    }
    assert_eq!(
        fs::metadata(directory.0.join("policy"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let mut tampered = bytes.clone();
    tampered[60] ^= 1;
    fs::write(directory.0.join("policy"), tampered).unwrap();
    assert!(file.read(&key, b"quota", 19).is_err());
    fs::write(directory.0.join("policy"), vec![0; 9270]).unwrap();
    assert_eq!(
        file.read(&key, b"quota", 19).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    drop(file);
    let flow = openPolicyFile(&directory.0).unwrap();
    fs::write(directory.0.join("policy"), bytes).unwrap();
    assert_eq!(
        flow.read(&key, b"quota").err().unwrap().kind(),
        io::ErrorKind::InvalidData
    );
}
#[test]
fn locksProfilesPermissionsAndPendingStayPrivate() {
    let directory = fixture::new();
    let other = fixture::new();
    let mut file = openQuotaFile(&directory.0).unwrap();
    assert_eq!(
        openQuotaFile(&directory.0).err().unwrap().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        openPolicyFile(&directory.0).err().unwrap().kind(),
        io::ErrorKind::WouldBlock
    );
    let flow = openPolicyFile(&other.0).unwrap();
    assert_eq!(
        openQuotaFile(&other.0).err().unwrap().kind(),
        io::ErrorKind::WouldBlock
    );
    let key = [71; 32];
    let record = checkpoint(1, 0, quotaContinuity::continuous);
    file.replace(&record, &key, b"quota").unwrap();
    assert_eq!(fs::metadata(directory.0.join("policy")).unwrap().len(), 53);
    assert_eq!(file.read(&key, b"quota", 1).unwrap(), record);
    fs::write(directory.0.join("pending"), b"owned pending evidence").unwrap();
    let error = file.replace(&record, &key, b"quota").unwrap_err();
    let detail = error
        .get_ref()
        .unwrap()
        .downcast_ref::<policyWriteError>()
        .unwrap();
    assert!(!detail.replacementMayBeVisible);
    assert!(!detail.temporaryMayRemain);
    assert_eq!(
        fs::read(directory.0.join("pending")).unwrap(),
        b"owned pending evidence"
    );
    assert_eq!(file.read(&key, b"quota", 1).unwrap(), record);
    fs::rename(directory.0.join("lock"), directory.0.join("moved-lock")).unwrap();
    assert_eq!(
        file.read(&key, b"quota", 0).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        file.read(&key, b"quota", 1).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    drop((file, flow));
    fs::set_permissions(other.0.clone(), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        openQuotaFile(&other.0).err().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
}
