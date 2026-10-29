#![cfg(feature = "routeControl")]
#![allow(non_snake_case)]
use std::{io, time::Duration};
use unifinet::control::routes::{changeRoute, routeAction, routeChangeContext, routeSpec};
fn fixture() -> routeSpec {
    routeSpec {
        destination: "198.51.100.0".parse().unwrap(),
        prefixLength: 24,
        nextHop: None,
        context: routeChangeContext::linux {
            interfaceIndex: 1,
            tableId: 1000,
            priority: 73,
        },
    }
}
#[test]
fn malformedSelectorsCannotReachNativeChanges() {
    let mut invalid = Vec::new();
    let mut row = fixture();
    row.prefixLength = 33;
    invalid.push(row);
    let mut row = fixture();
    row.destination = "198.51.100.1".parse().unwrap();
    invalid.push(row);
    let mut row = fixture();
    row.nextHop = Some("::1".parse().unwrap());
    invalid.push(row);
    let mut row = fixture();
    row.nextHop = Some("0.0.0.0".parse().unwrap());
    invalid.push(row);
    let mut row = fixture();
    row.nextHop = Some("224.0.0.1".parse().unwrap());
    invalid.push(row);
    let mut row = fixture();
    row.destination = "2001:db8::1".parse().unwrap();
    row.prefixLength = 64;
    invalid.push(row);
    for context in [
        routeChangeContext::linux {
            interfaceIndex: 0,
            tableId: 1000,
            priority: 73,
        },
        routeChangeContext::linux {
            interfaceIndex: 1,
            tableId: 0,
            priority: 73,
        },
        routeChangeContext::linux {
            interfaceIndex: 1,
            tableId: 1000,
            priority: 0,
        },
        routeChangeContext::windows {
            interfaceLuid: 0,
            metric: 0,
        },
        routeChangeContext::macos {
            interfaceIndex: 0,
            interfaceScoped: true,
        },
        routeChangeContext::macos {
            interfaceIndex: 65536,
            interfaceScoped: false,
        },
    ] {
        let mut row = fixture();
        row.context = context;
        invalid.push(row);
    }
    for row in invalid {
        for action in [routeAction::add, routeAction::delete] {
            assert_eq!(
                changeRoute(Duration::from_secs(1), &row, action)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }
    for timeout in [Duration::ZERO, Duration::MAX] {
        assert_eq!(
            changeRoute(timeout, &fixture(), routeAction::add)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
#[test]
fn foreignContextsAreExplicitlyUnsupported() {
    #[cfg(not(windows))]
    {
        let mut row = fixture();
        row.context = routeChangeContext::windows {
            interfaceLuid: 1,
            metric: 73,
        };
        assert_eq!(
            changeRoute(Duration::from_secs(1), &row, routeAction::add)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
    }
    #[cfg(not(target_os = "linux"))]
    assert_eq!(
        changeRoute(Duration::from_secs(1), &fixture(), routeAction::add)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
    #[cfg(not(target_os = "macos"))]
    {
        let mut row = fixture();
        row.context = routeChangeContext::macos {
            interfaceIndex: 7,
            interfaceScoped: true,
        };
        assert_eq!(
            changeRoute(Duration::from_secs(1), &row, routeAction::add)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
    }
}
#[cfg(target_os = "linux")]
#[test]
#[ignore = "Explicit disposable user/network namespace only; changes no host routes"]
fn isolatedRouteRoundtrip() {
    assert_eq!(
        std::env::var("unifinetRouteProof").as_deref(),
        Ok("isolated")
    );
    let map = std::fs::read_to_string("/proc/self/uid_map")
        .unwrap()
        .split_whitespace()
        .map(|value| value.parse::<u64>().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(map.len(), 3);
    assert_eq!(map[0], 0);
    assert!(map[1] > 0);
    assert_eq!(map[2], 1);
    assert_eq!(unsafe { libc::geteuid() }, 0);
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net").unwrap(),
        std::path::PathBuf::from(std::env::var("unifinetRouteOriginalNet").unwrap())
    );
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(30));
        std::process::exit(124);
    });
    fn ip(args: &[&str]) {
        let output = std::process::Command::new("ip")
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "isolated route fixture setup failed"
        );
    }
    ip(&[
        "link", "add", "routea", "type", "veth", "peer", "name", "routeb",
    ]);
    ip(&["link", "set", "routea", "up"]);
    ip(&["link", "set", "routeb", "up"]);
    ip(&["addr", "add", "192.0.2.1/24", "dev", "routea"]);
    ip(&["addr", "add", "2001:db8:1::1/64", "dev", "routea", "nodad"]);
    let index = unsafe { libc::if_nametoindex(c"routea".as_ptr()) };
    assert!(index > 0);
    fn exists(route: &routeSpec) -> bool {
        use unifinet::system::{addressFamily, routes::listRoutes};
        let family = if route.destination.is_ipv4() {
            addressFamily::ipv4
        } else {
            addressFamily::ipv6
        };
        let snapshot = listRoutes(family, Duration::from_secs(2), 16384).unwrap();
        assert!(!snapshot.truncated);
        snapshot.records.iter().any(|row| {
            row.destination.address == route.destination
                && row.destination.prefixLength == route.prefixLength
                && row.tableId == Some(1000)
                && row.metric == Some(73)
        })
    }
    for (destination, prefix, gateway) in [
        ("198.51.100.0", 24, None),
        ("203.0.113.0", 24, Some("192.0.2.2")),
        ("2001:db8:2::", 64, None),
        ("2001:db8:3::", 64, Some("2001:db8:1::2")),
    ] {
        let route = routeSpec {
            destination: destination.parse().unwrap(),
            prefixLength: prefix,
            nextHop: gateway.map(|value| value.parse().unwrap()),
            context: routeChangeContext::linux {
                interfaceIndex: index,
                tableId: 1000,
                priority: 73,
            },
        };
        assert!(!exists(&route));
        changeRoute(Duration::from_secs(2), &route, routeAction::add).unwrap();
        assert!(exists(&route));
        let duplicate = changeRoute(Duration::from_secs(2), &route, routeAction::add).unwrap_err();
        let detail = duplicate
            .get_ref()
            .unwrap()
            .downcast_ref::<unifinet::control::networkChangeError>()
            .unwrap();
        assert!(detail.submissionAttempted);
        assert!(!detail.nativeAcknowledged);
        assert_eq!(detail.nativeOsError, Some(libc::EEXIST));
        assert!(exists(&route));
        if route.nextHop.is_some() {
            let mut wrong = route.clone();
            wrong.nextHop = None;
            let error =
                changeRoute(Duration::from_secs(2), &wrong, routeAction::delete).unwrap_err();
            assert!(
                !error
                    .get_ref()
                    .unwrap()
                    .downcast_ref::<unifinet::control::networkChangeError>()
                    .unwrap()
                    .submissionAttempted
            );
            assert!(exists(&route));
        }
        changeRoute(Duration::from_secs(2), &route, routeAction::delete).unwrap();
        assert!(!exists(&route));
        let error = changeRoute(Duration::from_secs(2), &route, routeAction::delete).unwrap_err();
        assert!(
            !error
                .get_ref()
                .unwrap()
                .downcast_ref::<unifinet::control::networkChangeError>()
                .unwrap()
                .submissionAttempted
        );
    }
    {
        use unifinet::control::routes::{
            changeMultipathRoute, multipathMember, multipathRouteSpec,
        };
        use unifinet::system::{
            addressFamily,
            routes::{listRoutes, routePrefix},
        };
        let peerIndex = unsafe { libc::if_nametoindex(c"routeb".as_ptr()) };
        assert!(peerIndex > 0);
        for ipv6 in [false, true] {
            for gateways in [true, false] {
                let route = multipathRouteSpec {
                    destination: routePrefix {
                        address: if ipv6 { "2001:db8:5::" } else { "198.51.100.0" }
                            .parse()
                            .unwrap(),
                        prefixLength: if ipv6 { 64 } else { 24 },
                        scopeId: None,
                    },
                    tableId: 1000,
                    priority: 73,
                    members: vec![
                        multipathMember {
                            interfaceIndex: index,
                            gateway: gateways.then(|| {
                                if ipv6 { "2001:db8:1::2" } else { "192.0.2.2" }
                                    .parse()
                                    .unwrap()
                            }),
                            weight: 1,
                        },
                        multipathMember {
                            interfaceIndex: if gateways { index } else { peerIndex },
                            gateway: gateways.then(|| {
                                if ipv6 { "2001:db8:1::3" } else { "192.0.2.3" }
                                    .parse()
                                    .unwrap()
                            }),
                            weight: 256,
                        },
                    ],
                };
                let family = if ipv6 {
                    addressFamily::ipv6
                } else {
                    addressFamily::ipv4
                };
                if ipv6 && !gateways {
                    assert_eq!(
                        changeMultipathRoute(Duration::from_secs(2), &route, routeAction::add)
                            .unwrap_err()
                            .kind(),
                        io::ErrorKind::Unsupported
                    );
                    continue;
                }
                changeMultipathRoute(Duration::from_secs(2), &route, routeAction::add)
                    .unwrap_or_else(|error| {
                        panic!(
                            "{error:?}; snapshot={:?}",
                            listRoutes(family, Duration::from_secs(2), 16384)
                        )
                    });
                let error = changeMultipathRoute(Duration::from_secs(2), &route, routeAction::add)
                    .unwrap_err();
                assert!(
                    !error
                        .get_ref()
                        .unwrap()
                        .downcast_ref::<unifinet::control::networkChangeError>()
                        .unwrap()
                        .submissionAttempted
                );
                let mut wrong = route.clone();
                wrong.members[0].weight = 2;
                let error =
                    changeMultipathRoute(Duration::from_secs(2), &wrong, routeAction::delete)
                        .unwrap_err();
                assert!(
                    !error
                        .get_ref()
                        .unwrap()
                        .downcast_ref::<unifinet::control::networkChangeError>()
                        .unwrap()
                        .submissionAttempted
                );
                changeMultipathRoute(Duration::from_secs(2), &route, routeAction::delete).unwrap();
                assert!(
                    !listRoutes(family, Duration::from_secs(2), 16384)
                        .unwrap()
                        .records
                        .iter()
                        .any(|row| row.destination == route.destination
                            && row.tableId == Some(route.tableId)
                            && row.metric == Some(route.priority))
                );
            }
        }
    }
    ip(&[
        "-6",
        "route",
        "add",
        "2001:db8:4::/64",
        "table",
        "1000",
        "metric",
        "73",
        "proto",
        "static",
        "nexthop",
        "via",
        "2001:db8:1::2",
        "dev",
        "routea",
        "nexthop",
        "via",
        "2001:db8:1::3",
        "dev",
        "routea",
    ]);
    let multipath = routeSpec {
        destination: "2001:db8:4::".parse().unwrap(),
        prefixLength: 64,
        nextHop: Some("2001:db8:1::2".parse().unwrap()),
        context: routeChangeContext::linux {
            interfaceIndex: index,
            tableId: 1000,
            priority: 73,
        },
    };
    let refused = changeRoute(Duration::from_secs(2), &multipath, routeAction::delete).unwrap_err();
    assert!(
        !refused
            .get_ref()
            .unwrap()
            .downcast_ref::<unifinet::control::networkChangeError>()
            .unwrap()
            .submissionAttempted
    );
    assert!(exists(&multipath));
    ip(&["link", "del", "routea"]);
}

#[cfg(any(windows, target_os = "macos"))]
fn nativeRouteRoundtrip(context: routeChangeContext, expectedIndex: u32) {
    use unifinet::system::{addressFamily, routes::listRoutes};
    assert_eq!(
        std::env::var("unifinetRouteProof").as_deref(),
        Ok("dedicated")
    );
    let route = routeSpec {
        destination: std::env::var("unifinetRouteDestination")
            .unwrap()
            .parse()
            .unwrap(),
        prefixLength: std::env::var("unifinetRoutePrefix")
            .unwrap()
            .parse()
            .unwrap(),
        nextHop: std::env::var("unifinetRouteNextHop")
            .ok()
            .filter(|value| !value.is_empty())
            .map(|value| value.parse().unwrap()),
        context,
    };
    let family = if route.destination.is_ipv4() {
        addressFamily::ipv4
    } else {
        addressFamily::ipv6
    };
    let matches = |snapshot: &unifinet::system::routes::routeSnapshot| {
        !snapshot.truncated
            && snapshot.records.iter().any(|row| {
                row.destination.address == route.destination
                    && row.destination.prefixLength == route.prefixLength
            })
    };
    let before = listRoutes(family, Duration::from_secs(5), 16384).unwrap();
    assert!(!before.truncated);
    assert!(
        !matches(&before),
        "choose a unique documentation/test prefix with no existing route"
    );
    let added = changeRoute(Duration::from_secs(5), &route, routeAction::add);
    if let Err(error) = &added {
        eprintln!("Native route add error: {error:?}");
    }
    assert!(
        added.is_ok(),
        "Add failed/indeterminate; inspect native routes manually; no blind delete attempted"
    );
    let observed = listRoutes(family, Duration::from_secs(5), 16384);
    let duplicate = changeRoute(Duration::from_secs(5), &route, routeAction::add);
    // Delete only after acknowledged creation and preflight absence in this dedicated fixture.
    let removed = changeRoute(Duration::from_secs(5), &route, routeAction::delete);
    if let Err(error) = &removed {
        eprintln!("Native route delete error: {error:?}");
    }
    assert!(
        removed.is_ok(),
        "DELETE FAILED: inspect and remove only the dedicated test route manually"
    );
    let observed = observed.unwrap();
    assert!(matches(&observed));
    let selected = observed
        .records
        .iter()
        .find(|row| {
            row.destination.address == route.destination
                && row.destination.prefixLength == route.prefixLength
        })
        .unwrap();
    assert_eq!(
        selected
            .directNextHop
            .as_ref()
            .and_then(|hop| hop.interfaceIndex),
        Some(expectedIndex)
    );
    if let routeChangeContext::macos {
        interfaceScoped, ..
    } = route.context
    {
        assert_eq!(
            selected.nativeFlags.unwrap_or(0) & 0x1000000 != 0,
            interfaceScoped
        );
    }

    let duplicate = duplicate.unwrap_err();
    let detail = duplicate
        .get_ref()
        .unwrap()
        .downcast_ref::<unifinet::control::networkChangeError>()
        .unwrap();
    assert_eq!(
        detail.submissionAttempted,
        matches!(route.context, routeChangeContext::windows { .. })
    );
    assert!(!detail.nativeAcknowledged);
    assert_eq!(
        detail.nativeOsError.is_some(),
        matches!(route.context, routeChangeContext::windows { .. })
    );
    let after = listRoutes(family, Duration::from_secs(5), 16384).unwrap();
    assert!(!after.truncated);
    assert!(!matches(&after));
}

#[cfg(windows)]
#[test]
#[ignore = "Explicit disposable Windows VM/dedicated adapter route add/delete; read reports/route-control.md"]
fn nativeWindowsRouteRoundtrip() {
    use windows_sys::Win32::NetworkManagement::{
        IpHelper::ConvertInterfaceLuidToIndex, Ndis::NET_LUID_LH,
    };
    let luid: u64 = std::env::var("unifinetRouteLuid").unwrap().parse().unwrap();
    let mut index = 0;
    assert_eq!(
        unsafe { ConvertInterfaceLuidToIndex(&NET_LUID_LH { Value: luid }, &mut index) },
        0
    );
    assert!(index > 0);
    nativeRouteRoundtrip(
        routeChangeContext::windows {
            interfaceLuid: luid,
            metric: 73,
        },
        index,
    );
}
#[cfg(target_os = "macos")]
#[test]
#[ignore = "Explicit disposable Mac/dedicated interface route add/delete; read reports/route-control.md"]
fn nativeMacosRouteRoundtrip() {
    let index: u32 = std::env::var("unifinetRouteIndex")
        .unwrap()
        .parse()
        .unwrap();
    let scoped = match std::env::var("unifinetRouteScope").unwrap().as_str() {
        "scoped" => true,
        "global" => false,
        _ => panic!("explicit scoped/global context required"),
    };
    nativeRouteRoundtrip(
        routeChangeContext::macos {
            interfaceIndex: index,
            interfaceScoped: scoped,
        },
        index,
    );
}

#[test]
fn invalidMultipathSelectorsFailBeforeNativeWork() {
    use unifinet::control::routes::{changeMultipathRoute, multipathMember, multipathRouteSpec};
    use unifinet::system::routes::routePrefix;
    let route = multipathRouteSpec {
        destination: routePrefix {
            address: "198.51.100.0".parse().unwrap(),
            prefixLength: 24,
            scopeId: None,
        },
        tableId: 1000,
        priority: 73,
        members: vec![
            multipathMember {
                interfaceIndex: 1,
                gateway: None,
                weight: 1,
            },
            multipathMember {
                interfaceIndex: 2,
                gateway: None,
                weight: 256,
            },
        ],
    };
    let mut cases = Vec::new();
    for count in [0, 1, 257] {
        let mut row = route.clone();
        row.members = vec![row.members[0].clone(); count];
        cases.push(row);
    }
    for weight in [0, 257] {
        let mut row = route.clone();
        row.members[0].weight = weight;
        cases.push(row);
    }
    let mut row = route.clone();
    row.members[1] = row.members[0].clone();
    cases.push(row);
    let mut row = route.clone();
    row.members[0].interfaceIndex = 0;
    cases.push(row);
    let mut row = route.clone();
    row.members[0].gateway = Some("::1".parse().unwrap());
    cases.push(row);
    let mut row = route.clone();
    row.tableId = 0;
    cases.push(row);
    let mut row = route.clone();
    row.priority = 0;
    cases.push(row);
    let mut row = route.clone();
    row.destination.scopeId = Some(1);
    cases.push(row);
    let mut row = route.clone();
    row.destination.address = "198.51.100.1".parse().unwrap();
    cases.push(row);
    for action in [routeAction::add, routeAction::delete] {
        for row in &cases {
            assert_eq!(
                changeMultipathRoute(Duration::from_secs(1), row, action)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        for timeout in [Duration::ZERO, Duration::MAX] {
            assert_eq!(
                changeMultipathRoute(timeout, &route, action)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        #[cfg(not(target_os = "linux"))]
        assert_eq!(
            changeMultipathRoute(Duration::from_secs(1), &route, action)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
    }
}
