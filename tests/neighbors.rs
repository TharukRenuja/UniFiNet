#![cfg(feature = "neighborInfo")]
#![allow(non_snake_case)]
use std::{io, time::Duration};
use unifinet::system::{addressFamily, neighbors::listNeighbors};
#[test]
fn invalidQueriesAreRejected() {
    for (timeout, limit) in [
        (Duration::ZERO, 1),
        (Duration::MAX, 1),
        (Duration::from_secs(1), 0),
        (Duration::from_secs(1), 16385),
    ] {
        assert_eq!(
            listNeighbors(addressFamily::ipv4, timeout, limit)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
#[test]
fn nativeCacheCanBeReadWithoutDiscovery() {
    for family in [addressFamily::ipv4, addressFamily::ipv6] {
        let result = listNeighbors(family, Duration::from_secs(3), 16384).unwrap();
        assert_eq!(result.family, family);
        assert!(result.records.len() <= 16384);
        for row in result.records {
            assert_ne!(row.interfaceIndex, 0);
            #[cfg(target_os = "macos")]
            assert_eq!(row.nativeState, None);
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            assert!(row.nativeState.is_some());
            assert_eq!(row.address.is_ipv4(), family == addressFamily::ipv4);
            if let Some(link) = row.linkAddress {
                assert!(!link.is_empty());
                assert!(link.len() <= 256);
            }
        }
        let limited = listNeighbors(family, Duration::from_secs(3), 1).unwrap();
        assert!(limited.records.len() <= 1);
    }
}
#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
#[test]
fn unavailableBackendIsExplicit() {
    assert_eq!(
        listNeighbors(addressFamily::ipv4, Duration::from_secs(1), 1)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}
