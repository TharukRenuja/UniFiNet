#![cfg(feature = "topology")]
#![allow(non_snake_case)]
use unifinet::system::topology::openTopologyWatcher;
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
#[test]
fn ordinaryReadIsBoundedAndInitialStateNeedsSnapshots() {
    let mut watcher = openTopologyWatcher().unwrap();
    assert_eq!(
        watcher.readChanges(0).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert_eq!(
        watcher.readChanges(257).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    let first = watcher.readChanges(1).unwrap();
    assert!(first.resyncRequired);
    assert!(first.changes.len() <= 1);
    let next = watcher.readChanges(256).unwrap();
    assert!(next.changes.len() <= 256);
    watcher.close().unwrap();
}
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
#[test]
fn unsupportedNativeAdapterIsExplicit() {
    assert!(
        matches!(openTopologyWatcher(), Err(error) if error.kind() == std::io::ErrorKind::Unsupported)
    );
}

#[test]
fn compiledDiscoveryDoesNotOpenNativeWatcher() {
    use unifinet::capabilities::{capabilityStatus, getCompiledInspection, inspectionOperation};
    assert_eq!(
        getCompiledInspection(inspectionOperation::topologyNotifications),
        if cfg!(any(target_os = "linux", target_os = "macos", windows)) {
            capabilityStatus::compiled
        } else {
            capabilityStatus::notImplemented
        }
    );
}

#[cfg(target_os = "linux")]
#[test]
fn borrowedDescriptorRetainsNonblockingCloseOnExec() {
    use std::os::fd::{AsFd, AsRawFd};
    let watcher = openTopologyWatcher().unwrap();
    let descriptor = watcher.as_fd();
    let flags = unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETFL) };
    let descriptorFlags = unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETFD) };
    assert!(flags >= 0 && descriptorFlags >= 0);
    assert_ne!(flags & libc::O_NONBLOCK, 0);
    assert_ne!(descriptorFlags & libc::FD_CLOEXEC, 0);
}

#[test]
fn nextHopWatchIsExplicitAndInitiallyRequiresSnapshots() {
    let result = unifinet::system::topology::openNextHopWatcher();
    #[cfg(target_os = "linux")]
    {
        let mut watcher = result.unwrap();
        assert!(watcher.readChanges(1).unwrap().resyncRequired);
        assert_eq!(
            watcher.readChanges(0).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }
    #[cfg(not(target_os = "linux"))]
    assert!(matches!(result, Err(error) if error.kind() == std::io::ErrorKind::Unsupported));
}
