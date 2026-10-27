#![cfg(feature = "routeControl")]
#![allow(non_snake_case)]
use std::{io, time::Duration};
use unifinet::{
    control::routes::{changeNextHopRoute, nextHopRouteSpec, routeAction},
    system::routes::routePrefix,
};
fn fixture(ipv6: bool) -> nextHopRouteSpec {
    nextHopRouteSpec {
        destination: routePrefix {
            address: if ipv6 {
                "2001:db8:42::"
            } else {
                "198.51.100.0"
            }
            .parse()
            .unwrap(),
            prefixLength: if ipv6 { 64 } else { 24 },
            scopeId: None,
        },
        tableId: 70001,
        priority: 31001,
        nextHopId: 31001,
    }
}
#[test]
fn invalidSelectorsNeverReachNativeControl() {
    for ipv6 in [false, true] {
        let valid = fixture(ipv6);
        for timeout in [Duration::ZERO, Duration::MAX] {
            assert_eq!(
                changeNextHopRoute(timeout, &valid, routeAction::add)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        let mut cases = Vec::new();
        for field in 0..6 {
            let mut row = valid.clone();
            match field {
                0 => row.tableId = 0,
                1 => row.priority = 0,
                2 => row.nextHopId = 0,
                3 => row.destination.scopeId = Some(0),
                4 => row.destination.prefixLength = 129,
                _ => {
                    row.destination.address = if ipv6 {
                        "2001:db8:42::1"
                    } else {
                        "198.51.100.1"
                    }
                    .parse()
                    .unwrap()
                }
            }
            cases.push(row);
        }
        for row in cases {
            for action in [routeAction::add, routeAction::delete] {
                assert_eq!(
                    changeNextHopRoute(Duration::from_secs(1), &row, action)
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::InvalidInput
                );
            }
        }
    }
}
#[cfg(not(target_os = "linux"))]
#[test]
fn nativeIdsAreNotEmulated() {
    assert_eq!(
        changeNextHopRoute(Duration::from_secs(1), &fixture(false), routeAction::add)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "Explicit mapped-user fresh network namespace only"]
fn isolatedNextHopRouteControl() {
    use unifinet::system::{addressFamily, nexthops::listNextHopObjects, routes::listRoutes};
    assert_eq!(
        std::env::var("unifinetNextHopProof").as_deref(),
        Ok("isolated")
    );
    let map = std::fs::read_to_string("/proc/self/uid_map")
        .unwrap()
        .split_whitespace()
        .map(|v| v.parse::<u64>().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(map.len(), 3);
    assert_eq!(map[0], 0);
    assert!(map[1] > 0);
    assert_eq!(map[2], 1);
    assert_eq!(unsafe { libc::geteuid() }, 0);
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net").unwrap(),
        std::path::PathBuf::from(std::env::var("unifinetNextHopOriginalNet").unwrap())
    );
    assert!(
        std::process::Command::new("ip")
            .args(["link", "set", "lo", "up"])
            .status()
            .unwrap()
            .success()
    );
    let timeout = Duration::from_secs(2);
    let before = listNextHopObjects(timeout, 16384).unwrap();
    assert!(!before.truncated && before.records.is_empty());
    assert!(
        std::process::Command::new("ip")
            .args(["nexthop", "add", "id", "31002", "blackhole"])
            .status()
            .unwrap()
            .success()
    );
    for ipv6 in [false, true] {
        let mut spec = fixture(ipv6);
        spec.nextHopId = 31002;
        let error = changeNextHopRoute(timeout, &spec, routeAction::add).unwrap_err();
        let phase = error
            .get_ref()
            .and_then(|value| value.downcast_ref::<unifinet::control::networkChangeError>())
            .unwrap();
        assert!(!phase.submissionAttempted && !phase.nativeAcknowledged);
    }
    assert!(
        std::process::Command::new("ip")
            .args(["nexthop", "del", "id", "31002"])
            .status()
            .unwrap()
            .success()
    );
    for ipv6 in [false, true] {
        assert!(
            std::process::Command::new("ip")
                .args([
                    if ipv6 { "-6" } else { "-4" },
                    "nexthop",
                    "add",
                    "id",
                    "31001",
                    "dev",
                    "lo"
                ])
                .status()
                .unwrap()
                .success()
        );
        let spec = fixture(ipv6);
        let family = if ipv6 {
            addressFamily::ipv6
        } else {
            addressFamily::ipv4
        };
        let before = listRoutes(family, timeout, 16384).unwrap();
        assert!(
            !before.truncated
                && !before
                    .records
                    .iter()
                    .any(|row| row.tableId == Some(spec.tableId))
        );
        changeNextHopRoute(timeout, &spec, routeAction::add)
            .unwrap_or_else(|error| panic!("IPv6={ipv6} add failed: {error:?}"));
        let snapshot = listRoutes(family, timeout, 16384).unwrap();
        assert!(!snapshot.truncated);
        assert!(
            snapshot
                .records
                .iter()
                .any(|row| row.destination == spec.destination
                    && row.tableId == Some(spec.tableId)
                    && row.metric == Some(spec.priority)
                    && row.nextHopId == Some(spec.nextHopId))
        );
        assert!(changeNextHopRoute(timeout, &spec, routeAction::add).is_err());
        let mut wrong = spec.clone();
        wrong.nextHopId += 1;
        let error = changeNextHopRoute(timeout, &wrong, routeAction::delete).unwrap_err();
        let phase = error
            .get_ref()
            .and_then(|value| value.downcast_ref::<unifinet::control::networkChangeError>())
            .unwrap();
        assert!(!phase.submissionAttempted && !phase.nativeAcknowledged);
        changeNextHopRoute(timeout, &spec, routeAction::delete).unwrap();
        let after = listRoutes(family, timeout, 16384).unwrap();
        assert!(
            !after.truncated
                && !after
                    .records
                    .iter()
                    .any(|row| row.tableId == Some(spec.tableId))
        );
        assert!(changeNextHopRoute(timeout, &spec, routeAction::delete).is_err());
        assert!(
            std::process::Command::new("ip")
                .args(["nexthop", "del", "id", "31001"])
                .status()
                .unwrap()
                .success()
        );
    }
    let after = listNextHopObjects(timeout, 16384).unwrap();
    assert!(!after.truncated && after.records.is_empty());
}
