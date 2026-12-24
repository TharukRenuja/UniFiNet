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
        let result = match listRoutes(family, Duration::from_secs(3), 16384) {
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => continue,
            other => other.unwrap(),
        };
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
#[cfg(all(target_os = "linux", feature = "topology"))]
#[test]
fn observedRouteGraphReportsWatcherEvidence() {
    use unifinet::system::routes::listObservedRouteGraph;
    let result =
        listObservedRouteGraph(addressFamily::ipv4, Duration::from_secs(3), 16384, 16384).unwrap();
    assert_eq!(result.graph.routes.family, addressFamily::ipv4);
    assert!(result.routeEvidence.is_ok());
    if let Err(error) = result.nextHopEvidence {
        assert_eq!(error.kind, io::ErrorKind::Unsupported);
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

#[test]
fn lookupRejectsInvalidDeadlines() {
    use unifinet::system::routes::lookupRoute;
    for timeout in [Duration::ZERO, Duration::MAX] {
        assert_eq!(
            lookupRoute("127.0.0.1".parse().unwrap(), timeout)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
#[cfg(target_os = "linux")]
#[test]
fn kernelLookupFindsNativeLoopbackPaths() {
    use unifinet::system::routes::lookupRoute;
    for address in loopbacks() {
        let destination = address.parse().unwrap();
        let result = lookupRoute(destination, Duration::from_secs(3)).unwrap();
        assert_eq!(result.destination, destination);
        assert_eq!(result.route.destination.address, destination);
        assert_eq!(result.route.nativeKind, Some(2));
        assert!(result.route.directNextHop.unwrap().interfaceIndex.unwrap() > 0);
    }
}

#[cfg(target_os = "windows")]
#[test]
fn nativeWindowsLookupFindsLoopbackSourceAndInterface() {
    use unifinet::system::routes::lookupRoute;
    for address in loopbacks() {
        let destination = address.parse().unwrap();
        let result = lookupRoute(destination, Duration::from_secs(3)).unwrap();
        assert_eq!(result.destination, destination);
        assert_eq!(result.selectedSource.unwrap().address, destination);
        assert!(result.route.directNextHop.unwrap().interfaceIndex.unwrap() > 0);
    }
}

#[cfg(target_os = "macos")]
#[test]
fn nativeMacLookupFindsLoopbackPaths() {
    use unifinet::system::routes::lookupRoute;
    for address in loopbacks() {
        let destination = address.parse().unwrap();
        let result = lookupRoute(destination, Duration::from_secs(3)).unwrap();
        assert_eq!(result.destination, destination);
        assert!(result.route.directNextHop.unwrap().interfaceIndex.unwrap() > 0);
        assert_eq!(result.selectedSource, None);
    }
}

#[test]
fn interfaceLookupRejectsZeroAndInvalidDeadlines() {
    use unifinet::system::routes::lookupRouteOnInterface;
    let destination = "::1".parse().unwrap();
    assert_eq!(
        lookupRouteOnInterface(destination, 0, Duration::from_secs(1))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    for timeout in [Duration::ZERO, Duration::MAX] {
        assert_eq!(
            lookupRouteOnInterface(destination, 1, timeout)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
#[cfg(target_os = "macos")]
#[test]
fn interfaceLookupRejectsNativeIndexOverflow() {
    assert_eq!(
        unifinet::system::routes::lookupRouteOnInterface(
            "::1".parse().unwrap(),
            65536,
            Duration::from_secs(1)
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::InvalidInput
    );
}
#[cfg(target_os = "linux")]
#[test]
#[ignore = "Explicit disposable user/network namespace only; changes no host routes"]
fn isolatedInterfaceRouteLookup() {
    use unifinet::system::routes::{lookupRoute, lookupRouteOnInterface};
    assert_eq!(
        std::env::var("unifinetInterfaceRouteProof").as_deref(),
        Ok("isolated")
    );
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let map = std::fs::read_to_string("/proc/self/uid_map")
        .unwrap()
        .split_whitespace()
        .map(|value| value.parse::<u64>().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(map.len(), 3);
    assert_eq!(map[0], 0);
    assert!(map[1] > 0);
    assert_eq!(map[2], 1);
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net").unwrap(),
        std::path::PathBuf::from(std::env::var("unifinetInterfaceRouteOriginalNet").unwrap())
    );
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(30));
        std::process::exit(124);
    });
    fn run(args: &[&str]) {
        let output = std::process::Command::new("ip")
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    run(&["link", "set", "lo", "up"]);
    run(&[
        "link", "add", "proofa", "type", "veth", "peer", "name", "proofb",
    ]);
    for (name, v4, v6, metric) in [
        ("proofa", "198.51.100.1/24", "2001:db8:1::1/64", "10"),
        ("proofb", "198.51.101.1/24", "2001:db8:2::1/64", "20"),
    ] {
        run(&["link", "set", name, "up"]);
        run(&["addr", "add", v4, "dev", name]);
        run(&["-6", "addr", "add", v6, "dev", name, "nodad"]);
        run(&[
            "route",
            "add",
            "192.0.2.0/24",
            "dev",
            name,
            "metric",
            metric,
        ]);
        run(&[
            "-6",
            "route",
            "add",
            "2001:db8:3::/64",
            "dev",
            name,
            "metric",
            metric,
        ]);
    }
    let first = unsafe { libc::if_nametoindex(c"proofa".as_ptr()) };
    let second = unsafe { libc::if_nametoindex(c"proofb".as_ptr()) };
    assert!(first > 0 && second > 0 && first != second);
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").unwrap();
    std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1").unwrap();
    for destination in ["192.0.2.123", "2001:db8:3::123"] {
        let destination = destination.parse().unwrap();
        let original = lookupRoute(destination, Duration::from_secs(2)).unwrap();
        assert_eq!(
            original.route.directNextHop.unwrap().interfaceIndex,
            Some(first)
        );
        for index in [first, second] {
            let result =
                lookupRouteOnInterface(destination, index, Duration::from_secs(2)).unwrap();
            assert_eq!(result.destination, destination);
            assert_eq!(
                result.route.directNextHop.unwrap().interfaceIndex,
                Some(index)
            );
        }
        use unifinet::system::routes::lookupRouteWithMark;
        let flag = if destination.is_ipv4() { "-4" } else { "-6" };
        let host = destination.to_string();
        run(&[
            flag, "route", "add", "table", "70000", &host, "dev", "proofb",
        ]);
        run(&[
            flag,
            "rule",
            "add",
            "priority",
            "1000",
            "fwmark",
            "0x12/0xff",
            "table",
            "70000",
        ]);
        for (mark, expected) in [(0x12, second), (0x112, second), (0, first)] {
            let selected =
                lookupRouteWithMark(destination, None, mark, Duration::from_secs(2)).unwrap();
            assert_eq!(
                selected.route.directNextHop.unwrap().interfaceIndex,
                Some(expected)
            );
        }
        run(&[
            flag, "rule", "add", "priority", "999", "fwmark", "0/0xff", "table", "70000",
        ]);
        let selected =
            lookupRouteWithMark(destination, Some(second), 0, Duration::from_secs(2)).unwrap();
        assert_eq!(
            selected.route.directNextHop.unwrap().interfaceIndex,
            Some(second)
        );
        run(&[flag, "rule", "del", "priority", "999"]);
        assert_eq!(
            lookupRoute(destination, Duration::from_secs(2))
                .unwrap()
                .route
                .directNextHop
                .unwrap()
                .interfaceIndex,
            Some(first)
        );
        use unifinet::system::routes::{lookupRouteWithSelectors, routeLookupSelectors};
        let source: std::net::IpAddr = if destination.is_ipv4() {
            "198.51.100.1"
        } else {
            "2001:db8:1::1"
        }
        .parse()
        .unwrap();
        run(&[
            flag,
            "rule",
            "add",
            "priority",
            "998",
            "from",
            &source.to_string(),
            "table",
            "70000",
        ]);
        let selected = lookupRouteWithSelectors(
            destination,
            routeLookupSelectors {
                sourceAddress: Some(source),
                ..Default::default()
            },
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(
            selected.route.directNextHop.unwrap().interfaceIndex,
            Some(second)
        );
        run(&[flag, "rule", "del", "priority", "998"]);
        let selected = lookupRouteWithSelectors(
            destination,
            routeLookupSelectors {
                sourceAddress: Some(source),
                interfaceIndex: Some(second),
                packetMark: Some(0x12),
                ..Default::default()
            },
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(
            selected.route.directNextHop.unwrap().interfaceIndex,
            Some(second)
        );
        use unifinet::system::routes::routeFlowSelector;
        run(&[
            flag, "rule", "add", "priority", "997", "ipproto", "udp", "sport", "1000", "dport",
            "443", "table", "70000",
        ]);
        for (protocol, sourcePort, destinationPort, expected) in [
            (17, Some(1000), Some(443), second),
            (17, Some(1001), Some(443), first),
            (17, Some(1000), Some(444), first),
            (6, Some(1000), Some(443), first),
            (17, None, None, first),
        ] {
            let selected = lookupRouteWithSelectors(
                destination,
                routeLookupSelectors {
                    flow: Some(routeFlowSelector {
                        ipProtocol: protocol,
                        sourcePort,
                        destinationPort,
                    }),
                    ..Default::default()
                },
                Duration::from_secs(2),
            )
            .unwrap();
            assert_eq!(
                selected.route.directNextHop.unwrap().interfaceIndex,
                Some(expected)
            );
        }
        run(&[flag, "rule", "del", "priority", "997"]);
        let forwardedSource = if destination.is_ipv4() {
            "198.51.100.2"
        } else {
            "2001:db8:1::2"
        }
        .parse()
        .unwrap();
        run(&[
            flag, "rule", "add", "priority", "996", "iif", "proofa", "table", "70000",
        ]);
        let selected = lookupRouteWithSelectors(
            destination,
            routeLookupSelectors {
                ingressInterfaceIndex: Some(first),
                sourceAddress: Some(forwardedSource),
                ..Default::default()
            },
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(
            selected.route.directNextHop.unwrap().interfaceIndex,
            Some(second)
        );
        run(&[
            flag, "rule", "add", "priority", "995", "uidrange", "0-0", "table", "254",
        ]);
        let reference = std::process::Command::new("ip")
            .args([
                flag,
                "route",
                "get",
                &host,
                "from",
                &forwardedSource.to_string(),
                "iif",
                "proofa",
            ])
            .output()
            .unwrap();
        assert!(
            reference.status.success(),
            "{}",
            String::from_utf8_lossy(&reference.stderr)
        );
        let text = String::from_utf8(reference.stdout).unwrap();
        let words = text.split_whitespace().collect::<Vec<_>>();
        let device = words.windows(2).find(|pair| pair[0] == "dev").unwrap()[1];
        let expected = match device {
            "proofa" => first,
            "proofb" => second,
            _ => panic!("Unexpected native reference interface"),
        };
        let selected = lookupRouteWithSelectors(
            destination,
            routeLookupSelectors {
                ingressInterfaceIndex: Some(first),
                sourceAddress: Some(forwardedSource),
                ..Default::default()
            },
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(
            selected.route.directNextHop.unwrap().interfaceIndex,
            Some(expected)
        );
        run(&[flag, "rule", "del", "priority", "996"]);
        run(&[flag, "rule", "del", "priority", "995"]);
        run(&[flag, "rule", "del", "priority", "1000"]);
        run(&[
            flag, "route", "del", "table", "70000", &host, "dev", "proofb",
        ]);
        let error =
            lookupRouteOnInterface(destination, u32::MAX, Duration::from_secs(2)).unwrap_err();
        assert!(error.raw_os_error().is_some());
    }
}

#[test]
fn markedLookupRejectsInvalidBoundsBeforeNativeWork() {
    use unifinet::system::routes::lookupRouteWithMark;
    let destination = "127.0.0.1".parse().unwrap();
    for timeout in [Duration::ZERO, Duration::MAX] {
        assert_eq!(
            lookupRouteWithMark(destination, None, 0, timeout)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    assert_eq!(
        lookupRouteWithMark(destination, Some(0), 1, Duration::from_secs(1))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    #[cfg(not(target_os = "linux"))]
    assert_eq!(
        lookupRouteWithMark(destination, None, 0, Duration::from_secs(1))
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
    use unifinet::capabilities::{capabilityStatus, getCompiledInspection, inspectionOperation};
    assert_eq!(
        getCompiledInspection(inspectionOperation::markedRouteLookup),
        if cfg!(target_os = "linux") {
            capabilityStatus::compiled
        } else {
            capabilityStatus::notImplemented
        }
    );
}

#[test]
fn sourceLookupValidatesSelectorsBeforeNativeWork() {
    use unifinet::system::routes::{lookupRouteWithSelectors, routeLookupSelectors};
    let destination = "127.0.0.1".parse().unwrap();
    for source in ["::1", "0.0.0.0", "224.0.0.1", "255.255.255.255"] {
        let selectors = routeLookupSelectors {
            sourceAddress: Some(source.parse().unwrap()),
            ..Default::default()
        };
        assert_eq!(
            lookupRouteWithSelectors(destination, selectors, Duration::from_secs(1))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    let selectors = routeLookupSelectors {
        interfaceIndex: Some(0),
        ..Default::default()
    };
    assert_eq!(
        lookupRouteWithSelectors(destination, selectors, Duration::from_secs(1))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    for timeout in [Duration::ZERO, Duration::MAX] {
        assert_eq!(
            lookupRouteWithSelectors(destination, routeLookupSelectors::default(), timeout)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    assert_eq!(
        lookupRouteWithSelectors(
            destination,
            routeLookupSelectors {
                sourceAddress: Some(destination),
                ..Default::default()
            },
            Duration::from_secs(1)
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::Unsupported
    );
}
#[cfg(any(target_os = "linux", windows))]
#[test]
fn nativeSourceLookupUsesExplicitLoopbackInterface() {
    use unifinet::system::routes::{lookupRoute, lookupRouteWithSelectors, routeLookupSelectors};
    for address in loopbacks() {
        let destination = address.parse().unwrap();
        let original = lookupRoute(destination, Duration::from_secs(3)).unwrap();
        let index = original
            .route
            .directNextHop
            .unwrap()
            .interfaceIndex
            .unwrap();
        let selected = lookupRouteWithSelectors(
            destination,
            routeLookupSelectors {
                sourceAddress: Some(destination),
                interfaceIndex: Some(index),
                packetMark: None,
                ..Default::default()
            },
            Duration::from_secs(3),
        )
        .unwrap();
        assert_eq!(selected.destination, destination);
        assert_eq!(
            selected.route.directNextHop.unwrap().interfaceIndex,
            Some(index)
        );
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn transportSelectorsAreNotSilentlyIgnored() {
    use unifinet::system::routes::{
        lookupRouteWithSelectors, routeFlowSelector, routeLookupSelectors,
    };
    let selectors = routeLookupSelectors {
        flow: Some(routeFlowSelector {
            ipProtocol: 17,
            sourcePort: Some(0),
            destinationPort: Some(443),
        }),
        ..Default::default()
    };
    assert_eq!(
        lookupRouteWithSelectors(
            "127.0.0.1".parse().unwrap(),
            selectors,
            Duration::from_secs(1)
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::Unsupported
    );
}

#[test]
fn forwardingLookupRequiresSourceAndNonzeroIngress() {
    use unifinet::system::routes::{lookupRouteWithSelectors, routeLookupSelectors};
    for selectors in [
        routeLookupSelectors {
            ingressInterfaceIndex: Some(1),
            ..Default::default()
        },
        routeLookupSelectors {
            ingressInterfaceIndex: Some(0),
            sourceAddress: Some("192.0.2.1".parse().unwrap()),
            ..Default::default()
        },
    ] {
        assert_eq!(
            lookupRouteWithSelectors(
                "198.51.100.1".parse().unwrap(),
                selectors,
                Duration::from_secs(1)
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    #[cfg(not(target_os = "linux"))]
    assert_eq!(
        lookupRouteWithSelectors(
            "198.51.100.1".parse().unwrap(),
            routeLookupSelectors {
                ingressInterfaceIndex: Some(1),
                sourceAddress: Some("192.0.2.1".parse().unwrap()),
                ..Default::default()
            },
            Duration::from_secs(1)
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::Unsupported
    );
}

/// Loopback addresses this host can actually use.
#[allow(dead_code)]
fn loopbacks() -> Vec<&'static str> {
    ["127.0.0.1", "::1"]
        .into_iter()
        .filter(|ip| std::net::TcpListener::bind((*ip, 0)).is_ok())
        .collect()
}
