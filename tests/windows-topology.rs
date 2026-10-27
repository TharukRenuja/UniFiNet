#![cfg(all(windows, feature = "topology"))]
#![allow(non_snake_case, non_camel_case_types)]
//! Native lifecycle fixture for the Windows topology watcher.
//!
//! It opens and closes the real registrations without changing host topology. The
//! first read must request a snapshot resync; later reads may legitimately observe
//! unrelated host activity, so only bounds and successful cancellation are asserted.

use std::io;
use unifinet::system::topology::openTopologyWatcher;

#[test]
fn nativeLifecycleInitialResyncAndBoundedRead() {
    let mut watcher = openTopologyWatcher().expect("open Windows topology registrations");
    {
        use std::os::windows::io::{AsHandle, AsRawHandle};
        use windows_sys::Win32::{
            Foundation::WAIT_OBJECT_0, System::Threading::WaitForSingleObject,
        };
        assert_eq!(
            unsafe { WaitForSingleObject(watcher.as_handle().as_raw_handle(), 0) },
            WAIT_OBJECT_0
        );
    }
    for limit in [0, 257] {
        assert_eq!(
            watcher.readChanges(limit).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
    let first = watcher.readChanges(256).expect("read first topology batch");
    assert!(
        first.resyncRequired,
        "first batch must request a fresh snapshot"
    );
    assert!(first.changes.len() <= 256);
    let second = watcher
        .readChanges(256)
        .expect("read second topology batch");
    assert!(second.changes.len() <= 256);
    watcher
        .close()
        .expect("acknowledge native callback cancellation");
}

#[test]
fn repeatedOpenAndCloseAcknowledgesCancellation() {
    for _ in 0..3 {
        let mut watcher = openTopologyWatcher().expect("open Windows topology registrations");
        let batch = watcher.readChanges(1).expect("read bounded batch");
        assert!(batch.changes.len() <= 1);
        watcher
            .close()
            .expect("acknowledge native callback cancellation");
    }
}
