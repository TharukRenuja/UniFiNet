#![cfg(feature = "routeInfo")]
#![allow(non_snake_case)]
use std::{io, time::Duration};
use unifinet::system::{addressFamily, routes::listRoutes};
#[test]
fn invalidQueriesAreRejected() {
    for (timeout, limit) in [
        (Duration::ZERO, 1),
        (Duration::MAX, 1),
        (Duration::from_secs(1), 0),
        (Duration::from_secs(1), 16385),
    ] {
        assert_eq!(
            listRoutes(addressFamily::ipv4, timeout, limit)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
#[test]
fn nativeRoutesAndRecordLimit() {
    for family in [addressFamily::ipv4, addressFamily::ipv6] {
        let result = listRoutes(family, Duration::from_secs(3), 16384).unwrap();
        assert_eq!(result.family, family);
        assert!(result.records.len() <= 16384);
        for row in result.records {
            assert_eq!(
                row.destination.address.is_ipv4(),
                family == addressFamily::ipv4
            );
            assert!(
                row.destination.prefixLength
                    <= if family == addressFamily::ipv4 {
                        32
                    } else {
                        128
                    }
            );
            for path in row.nextHops.iter().chain(row.directNextHop.iter()) {
                if let Some(index) = path.interfaceIndex {
                    assert_ne!(index, 0);
                }
                if let Some(weight) = path.weight {
                    assert!((1..=256).contains(&weight));
                }
            }
        }
        let limited = listRoutes(family, Duration::from_secs(3), 1).unwrap();
        assert!(limited.records.len() <= 1);
    }
}
#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
#[test]
fn unavailableBackendIsExplicit() {
    assert_eq!(
        listRoutes(addressFamily::ipv4, Duration::from_secs(1), 1)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}
