#![cfg(feature = "routeControl")]
#![allow(non_snake_case)]
use std::{io, time::Duration};
use unifinet::{
    control::routes::{
        changeNextHopObject, changeNextHopRoute, nextHopRouteSpec, nextHopSpec, routeAction,
    },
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
    requireIsolatedNamespace();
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
        let spec = fixture(ipv6);
        let family = if ipv6 {
            addressFamily::ipv6
        } else {
            addressFamily::ipv4
        };
        let address = if ipv6 {
            "2001:db8:1::2/64"
        } else {
            "192.0.2.2/24"
        };
        let mut command = std::process::Command::new("ip");
        command.args(["address", "add", address, "dev", "lo"]);
        if ipv6 {
            command.arg("nodad");
        }
        assert!(command.status().unwrap().success());
        let peer = if ipv6 { "2001:db8:1::1" } else { "192.0.2.1" }
            .parse()
            .unwrap();
        for gateway in [None, Some(peer)] {
            let object = nextHopSpec {
                id: spec.nextHopId,
                family,
                interfaceIndex: 1,
                gateway,
            };
            if ipv6 && gateway.is_some() {
                // Linux rejects a remote IPv6 gateway through loopback, as iproute2 also confirms.
                let error = changeNextHopObject(timeout, &object, routeAction::add).unwrap_err();
                let phase = error
                    .get_ref()
                    .and_then(|value| value.downcast_ref::<unifinet::control::networkChangeError>())
                    .unwrap();
                assert!(phase.submissionAttempted && !phase.nativeAcknowledged);
                assert_eq!(phase.nativeOsError, Some(libc::EHOSTUNREACH));
                let snapshot = listNextHopObjects(timeout, 16384).unwrap();
                assert!(
                    !snapshot.truncated && !snapshot.records.iter().any(|row| row.id == object.id)
                );
                continue;
            }
            changeNextHopObject(timeout, &object, routeAction::add).unwrap();
            assert!(changeNextHopObject(timeout, &object, routeAction::add).is_err());
            let mut wrongObject = object.clone();
            wrongObject.interfaceIndex = 2;
            let error =
                changeNextHopObject(timeout, &wrongObject, routeAction::delete).unwrap_err();
            let phase = error
                .get_ref()
                .and_then(|value| value.downcast_ref::<unifinet::control::networkChangeError>())
                .unwrap();
            assert!(!phase.submissionAttempted);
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
            let error = changeNextHopObject(timeout, &object, routeAction::delete).unwrap_err();
            let phase = error
                .get_ref()
                .and_then(|value| value.downcast_ref::<unifinet::control::networkChangeError>())
                .unwrap();
            assert!(!phase.submissionAttempted && !phase.nativeAcknowledged);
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
            changeNextHopObject(timeout, &object, routeAction::delete).unwrap();
            assert!(changeNextHopObject(timeout, &object, routeAction::delete).is_err());
        }
    }
    let after = listNextHopObjects(timeout, 16384).unwrap();
    assert!(!after.truncated && after.records.is_empty());
}

#[test]
fn invalidObjectsNeverReachNativeControl() {
    use unifinet::system::addressFamily;
    let valid = nextHopSpec {
        id: 42,
        family: addressFamily::ipv4,
        interfaceIndex: 1,
        gateway: None,
    };
    for timeout in [Duration::ZERO, Duration::MAX] {
        assert_eq!(
            changeNextHopObject(timeout, &valid, routeAction::add)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    for index in 0..7 {
        let mut row = valid.clone();
        match index {
            0 => row.id = 0,
            1 => row.interfaceIndex = 0,
            2 => row.interfaceIndex = u32::MAX,
            3 => row.gateway = Some("::1".parse().unwrap()),
            4 => row.gateway = Some("0.0.0.0".parse().unwrap()),
            5 => row.gateway = Some("224.0.0.1".parse().unwrap()),
            _ => {
                row.family = addressFamily::ipv6;
                row.gateway = Some("::".parse().unwrap());
            }
        }
        for action in [routeAction::add, routeAction::delete] {
            assert_eq!(
                changeNextHopObject(Duration::from_secs(1), &row, action)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    assert_eq!(
        changeNextHopObject(Duration::from_secs(1), &valid, routeAction::add)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}

#[cfg(target_os = "linux")]
fn requireIsolatedNamespace() {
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
}

#[test]
fn invalidGroupsNeverReachNativeControl() {
    use unifinet::control::routes::{changeNextHopGroup, nextHopGroupMember, nextHopGroupSpec};
    let member = nextHopGroupMember { id: 41, weight: 1 };
    let valid = nextHopGroupSpec {
        id: 42,
        members: vec![member],
    };
    for timeout in [Duration::ZERO, Duration::MAX] {
        assert_eq!(
            changeNextHopGroup(timeout, &valid, routeAction::add)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    for field in 0..7 {
        let mut bad = valid.clone();
        match field {
            0 => bad.id = 0,
            1 => bad.members.clear(),
            2 => bad.members = vec![member; 4097],
            3 => bad.members[0].id = 0,
            4 => bad.members[0].id = 42,
            5 => bad.members[0].weight = 0,
            _ => bad.members.push(member),
        }
        for action in [routeAction::add, routeAction::delete] {
            assert_eq!(
                changeNextHopGroup(Duration::from_secs(1), &bad, action)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    assert_eq!(
        changeNextHopGroup(Duration::from_secs(1), &valid, routeAction::add)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}
#[cfg(target_os = "linux")]
#[test]
#[ignore = "Explicit mapped-user fresh network namespace only"]
fn isolatedNextHopGroupControl() {
    runGroupProof(None);
}
#[cfg(target_os = "linux")]
#[test]
#[ignore = "Explicit mapped-user fresh network namespace only"]
fn isolatedResilientNextHopGroupControl() {
    runGroupProof(Some(unifinet::control::routes::resilientNextHopOptions {
        bucketCount: 63,
        idleTimerClockTicks: 100,
        unbalancedTimerClockTicks: 200,
    }));
}
#[cfg(target_os = "linux")]
fn runGroupProof(options: Option<unifinet::control::routes::resilientNextHopOptions>) {
    use unifinet::{
        control::routes::{changeNextHopGroup, nextHopGroupMember, nextHopGroupSpec},
        system::{addressFamily, nexthops::listNextHopObjects},
    };
    requireIsolatedNamespace();
    let timeout = Duration::from_secs(2);
    let changeGroup = |spec: &nextHopGroupSpec, action| {
        if let Some(options) = options.as_ref() {
            unifinet::control::routes::changeResilientNextHopGroup(timeout, spec, options, action)
        } else {
            changeNextHopGroup(timeout, spec, action)
        }
    };
    let before = listNextHopObjects(timeout, 16384).unwrap();
    assert!(!before.truncated && before.records.is_empty());
    for ipv6 in [false, true] {
        let family = if ipv6 {
            addressFamily::ipv6
        } else {
            addressFamily::ipv4
        };
        let objects = [
            nextHopSpec {
                id: 31011,
                family,
                interfaceIndex: 1,
                gateway: None,
            },
            nextHopSpec {
                id: 31012,
                family,
                interfaceIndex: 1,
                gateway: None,
            },
        ];
        for object in &objects {
            changeNextHopObject(timeout, object, routeAction::add).unwrap();
        }
        let mut spec = nextHopGroupSpec {
            id: 31013,
            members: vec![
                nextHopGroupMember {
                    id: 31011,
                    weight: 1,
                },
                nextHopGroupMember {
                    id: 31012,
                    weight: 65535,
                },
            ],
        };
        changeGroup(&spec, routeAction::add).unwrap();
        assert!(changeGroup(&spec, routeAction::add).is_err());
        let error = changeNextHopObject(timeout, &objects[0], routeAction::delete).unwrap_err();
        let phase = error
            .get_ref()
            .and_then(|value| value.downcast_ref::<unifinet::control::networkChangeError>())
            .unwrap();
        assert!(!phase.submissionAttempted);
        let mut wrong = spec.clone();
        wrong.members[1].weight = 1;
        let error = changeGroup(&wrong, routeAction::delete).unwrap_err();
        let phase = error
            .get_ref()
            .and_then(|value| value.downcast_ref::<unifinet::control::networkChangeError>())
            .unwrap();
        assert!(!phase.submissionAttempted);
        let mut route = fixture(ipv6);
        route.nextHopId = spec.id;
        changeNextHopRoute(timeout, &route, routeAction::add).unwrap();
        let error = changeGroup(&spec, routeAction::delete).unwrap_err();
        let phase = error
            .get_ref()
            .and_then(|value| value.downcast_ref::<unifinet::control::networkChangeError>())
            .unwrap();
        assert!(!phase.submissionAttempted);
        if options.is_none() {
            use unifinet::control::routes::replaceNextHopGroup;
            let mut replacement = spec.clone();
            replacement.members = vec![nextHopGroupMember {
                id: 31012,
                weight: 7,
            }];
            let error = replaceNextHopGroup(timeout, &wrong, &replacement).unwrap_err();
            let phase = error
                .get_ref()
                .unwrap()
                .downcast_ref::<unifinet::control::networkChangeError>()
                .unwrap();
            assert!(!phase.submissionAttempted);
            let mut missing = replacement.clone();
            missing.members[0].id = 31999;
            let error = replaceNextHopGroup(timeout, &spec, &missing).unwrap_err();
            let phase = error
                .get_ref()
                .unwrap()
                .downcast_ref::<unifinet::control::networkChangeError>()
                .unwrap();
            assert!(!phase.submissionAttempted);
            replaceNextHopGroup(timeout, &spec, &replacement).unwrap();
            let snapshot = listNextHopObjects(timeout, 16384).unwrap();
            let group = snapshot
                .records
                .iter()
                .find(|row| row.id == spec.id)
                .unwrap();
            assert_eq!(group.members.len(), 1);
            assert_eq!(
                (group.members[0].id, group.members[0].nativeWeightLow),
                (31012, 6)
            );
            spec = replacement;
        } else if let Some(options) = options.as_ref() {
            use unifinet::control::routes::replaceResilientNextHopGroup;
            let mut replacement = spec.clone();
            replacement.members = vec![nextHopGroupMember {
                id: 31012,
                weight: 7,
            }];
            let mut updatedOptions = *options;
            updatedOptions.idleTimerClockTicks = 200;
            updatedOptions.unbalancedTimerClockTicks = 300;
            let error = replaceResilientNextHopGroup(
                timeout,
                &wrong,
                options,
                &replacement,
                &updatedOptions,
            )
            .unwrap_err();
            let phase = error
                .get_ref()
                .unwrap()
                .downcast_ref::<unifinet::control::networkChangeError>()
                .unwrap();
            assert!(!phase.submissionAttempted);
            replaceResilientNextHopGroup(timeout, &spec, options, &replacement, &updatedOptions)
                .unwrap();
            let snapshot = listNextHopObjects(timeout, 16384).unwrap();
            let group = snapshot
                .records
                .iter()
                .find(|row| row.id == spec.id)
                .unwrap();
            assert_eq!(group.members.len(), 1);
            assert_eq!(
                (group.members[0].id, group.members[0].nativeWeightLow),
                (31012, 6)
            );
            let configuration = group.resilient.as_ref().unwrap();
            assert_eq!(configuration.bucketCount, Some(options.bucketCount));
            assert_eq!(configuration.idleTimerClockTicks, Some(200));
            assert_eq!(configuration.unbalancedTimerClockTicks, Some(300));
            replaceResilientNextHopGroup(timeout, &replacement, &updatedOptions, &spec, options)
                .unwrap();
        }
        changeNextHopRoute(timeout, &route, routeAction::delete).unwrap();
        changeGroup(&spec, routeAction::delete).unwrap();
        for object in &objects {
            changeNextHopObject(timeout, object, routeAction::delete).unwrap();
        }
    }
    let after = listNextHopObjects(timeout, 16384).unwrap();
    assert!(!after.truncated && after.records.is_empty());
}

#[test]
fn resilientOptionsAreValidatedBeforeNativeWork() {
    use unifinet::control::routes::{
        changeResilientNextHopGroup, nextHopGroupMember, nextHopGroupSpec, resilientNextHopOptions,
    };
    let spec = nextHopGroupSpec {
        id: 42,
        members: vec![nextHopGroupMember { id: 41, weight: 1 }],
    };
    let mut options = resilientNextHopOptions {
        bucketCount: 0,
        idleTimerClockTicks: 0,
        unbalancedTimerClockTicks: 0,
    };
    assert_eq!(
        changeResilientNextHopGroup(Duration::from_secs(1), &spec, &options, routeAction::add)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    options.bucketCount = 63;
    for timeout in [Duration::ZERO, Duration::MAX] {
        assert_eq!(
            changeResilientNextHopGroup(timeout, &spec, &options, routeAction::add)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    let mut invalid = spec.clone();
    invalid.members[0].id = 42;
    assert_eq!(
        changeResilientNextHopGroup(Duration::from_secs(1), &invalid, &options, routeAction::add)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    #[cfg(not(target_os = "linux"))]
    assert_eq!(
        changeResilientNextHopGroup(Duration::from_secs(1), &spec, &options, routeAction::add)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}

#[test]
fn groupReplacementRejectsInvalidOrDifferentIdsBeforeNativeAccess() {
    use unifinet::control::routes::{nextHopGroupMember, nextHopGroupSpec, replaceNextHopGroup};
    let group = nextHopGroupSpec {
        id: 42,
        members: vec![nextHopGroupMember { id: 41, weight: 1 }],
    };
    for timeout in [Duration::ZERO, Duration::MAX] {
        assert_eq!(
            replaceNextHopGroup(timeout, &group, &group)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    for field in 0..4 {
        let mut replacement = group.clone();
        match field {
            0 => replacement.id = 43,
            1 => replacement.members.clear(),
            2 => replacement.members[0].weight = 0,
            _ => replacement.members.push(group.members[0]),
        }
        assert_eq!(
            replaceNextHopGroup(Duration::from_secs(1), &group, &replacement)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    #[cfg(not(target_os = "linux"))]
    assert_eq!(
        replaceNextHopGroup(Duration::from_secs(1), &group, &group)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}

#[test]
fn resilientReplacementRejectsBucketResizeBeforeNativeWork() {
    use unifinet::control::routes::{
        nextHopGroupMember, nextHopGroupSpec, replaceResilientNextHopGroup, resilientNextHopOptions,
    };
    let group = nextHopGroupSpec {
        id: 42,
        members: vec![nextHopGroupMember { id: 41, weight: 1 }],
    };
    let options = resilientNextHopOptions {
        bucketCount: 8,
        idleTimerClockTicks: 100,
        unbalancedTimerClockTicks: 0,
    };
    for buckets in [0, 16] {
        let mut replacement = options;
        replacement.bucketCount = buckets;
        assert_eq!(
            replaceResilientNextHopGroup(
                Duration::from_secs(1),
                &group,
                &options,
                &group,
                &replacement
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    assert_eq!(
        replaceResilientNextHopGroup(Duration::ZERO, &group, &options, &group, &options)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    #[cfg(not(target_os = "linux"))]
    assert_eq!(
        replaceResilientNextHopGroup(Duration::from_secs(1), &group, &options, &group, &options)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}
