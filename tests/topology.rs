#![cfg(feature = "topology")]
#![allow(non_snake_case)]
use unifinet::system::topology::openTopologyWatcher;
#[cfg(target_os = "linux")]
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
}
#[cfg(not(target_os = "linux"))]
#[test]
fn unsupportedNativeAdapterIsExplicit() {
    assert!(
        matches!(openTopologyWatcher(), Err(error) if error.kind() == std::io::ErrorKind::Unsupported)
    );
}
