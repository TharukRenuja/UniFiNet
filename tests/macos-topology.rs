//! macOS native topology-watcher gates. Read-only routing-socket subscription; no
//! host mutations, filters or polling. Runtime execution is deferred to an actual Mac.
#![cfg(all(feature = "topology", target_os = "macos"))]
#![allow(non_snake_case)]
use unifinet::system::topology::openTopologyWatcher;

#[test]
#[ignore = "Live macOS routing-socket subscription on an ordinary Mac; changes no host state; read reports/work-log.md"]
fn invalidLimitsAreRejectedBeforeNativeRead() {
    let mut watcher = openTopologyWatcher().unwrap();
    assert_eq!(
        watcher.readChanges(0).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert_eq!(
        watcher.readChanges(257).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
}

#[test]
#[ignore = "Live macOS routing-socket subscription on an ordinary Mac; changes no host state; read reports/work-log.md"]
fn liveSubscribeIsBoundedAndInitialBatchRequiresSnapshots() {
    let mut watcher = openTopologyWatcher().unwrap();
    let first = watcher.readChanges(1).unwrap();
    assert!(first.resyncRequired);
    assert!(first.changes.len() <= 1);
    let next = watcher.readChanges(256).unwrap();
    assert!(next.changes.len() <= 256);
    // A drained socket returns promptly without spinning; no blocking guarantee.
    let drained = watcher.readChanges(256).unwrap();
    assert!(drained.changes.len() <= 256);
}

#[test]
#[ignore = "Explicit ordinary Mac routing-socket subscription only"]
fn borrowedDescriptorIsNonblockingAndCloseOnExec() {
    use std::os::fd::{AsFd, AsRawFd};
    let watcher = openTopologyWatcher().unwrap();
    let descriptor = watcher.as_fd();
    let flags = unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETFL) };
    let descriptorFlags = unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETFD) };
    assert!(flags >= 0 && descriptorFlags >= 0);
    assert_ne!(flags & libc::O_NONBLOCK, 0);
    assert_ne!(descriptorFlags & libc::FD_CLOEXEC, 0);
}
