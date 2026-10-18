#![cfg(feature = "socketInfo")]
#![allow(non_snake_case)]
use std::{io, time::Duration};
use unifinet::system::sockets::listSocketDescriptors;
#[test]
fn invalidDescriptorQueriesAreRejected() {
    for (pid, timeout, limit) in [
        (0, Duration::from_secs(1), 1),
        (u32::MAX, Duration::from_secs(1), 1),
        (1, Duration::ZERO, 1),
        (1, Duration::MAX, 1),
        (1, Duration::from_secs(1), 0),
        (1, Duration::from_secs(1), 16385),
    ] {
        assert_eq!(
            listSocketDescriptors(pid, timeout, limit)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn ownDescriptorsPreserveSocketAndDuplicateEvidence() {
    use std::{
        fs::File,
        net::{TcpListener, UdpSocket},
        os::fd::AsRawFd,
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let duplicate = listener.try_clone().unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let file = File::open(std::env::current_exe().unwrap()).unwrap();
    let result = listSocketDescriptors(std::process::id(), Duration::from_secs(3), 16384).unwrap();
    assert_eq!(result.processId, std::process::id());
    assert!(!result.truncated);
    for descriptor in [listener.as_raw_fd(), duplicate.as_raw_fd(), udp.as_raw_fd()] {
        assert!(
            result
                .records
                .iter()
                .any(|row| row.descriptor == descriptor as u32)
        );
    }
    assert!(
        !result
            .records
            .iter()
            .any(|row| row.descriptor == file.as_raw_fd() as u32)
    );
    let first = result
        .records
        .iter()
        .find(|row| row.descriptor == listener.as_raw_fd() as u32)
        .unwrap();
    let second = result
        .records
        .iter()
        .find(|row| row.descriptor == duplicate.as_raw_fd() as u32)
        .unwrap();
    #[cfg(target_os = "linux")]
    {
        assert!(first.nativeInode.is_some());
        assert_eq!(first.nativeInode, second.nativeInode);
    }
    #[cfg(target_os = "macos")]
    {
        assert!(first.nativeInode.is_none());
        assert!(second.nativeInode.is_none());
    }
    let limited = listSocketDescriptors(std::process::id(), Duration::from_secs(3), 1).unwrap();
    assert_eq!(limited.records.len(), 1);
    assert!(limited.truncated);
}
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[test]
fn unavailableBackendIsExplicit() {
    assert_eq!(
        listSocketDescriptors(std::process::id(), Duration::from_secs(1), 1)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}
