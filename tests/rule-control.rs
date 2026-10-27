#![cfg(feature = "routeControl")]
#![allow(non_snake_case)]
use std::{io, time::Duration};
use unifinet::{
    control::routes::{changeRoutingRule, routeAction, routingRuleSpec},
    system::routes::routePrefix,
};
fn fixture(ipv6: bool) -> routingRuleSpec {
    routingRuleSpec {
        source: routePrefix {
            address: if ipv6 { "2001:db8:1::" } else { "192.0.2.0" }
                .parse()
                .unwrap(),
            prefixLength: if ipv6 { 64 } else { 24 },
            scopeId: None,
        },
        destination: routePrefix {
            address: if ipv6 { "2001:db8:2::" } else { "198.51.100.0" }
                .parse()
                .unwrap(),
            prefixLength: if ipv6 { 64 } else { 24 },
            scopeId: None,
        },
        priority: 31000,
        tableId: 70000,
    }
}
#[test]
fn invalidRuleSelectorsFailBeforeNativeWork() {
    let timeout = Duration::from_secs(1);
    for ipv6 in [false, true] {
        let valid = fixture(ipv6);
        for duration in [Duration::ZERO, Duration::MAX] {
            assert_eq!(
                changeRoutingRule(duration, &valid, routeAction::add)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        let mut cases = Vec::new();
        let mut row = valid.clone();
        row.priority = 0;
        cases.push(row);
        let mut row = valid.clone();
        row.tableId = 0;
        cases.push(row);
        let mut row = valid.clone();
        row.source.scopeId = Some(1);
        cases.push(row);
        let mut row = valid.clone();
        row.destination.scopeId = Some(0);
        cases.push(row);
        let mut row = valid.clone();
        row.source.prefixLength = 129;
        cases.push(row);
        let mut row = valid.clone();
        row.source.address = if ipv6 { "2001:db8:1::1" } else { "192.0.2.1" }
            .parse()
            .unwrap();
        cases.push(row);
        let mut row = valid.clone();
        row.destination.address = if ipv6 { "198.51.100.0" } else { "2001:db8:2::" }
            .parse()
            .unwrap();
        cases.push(row);
        for rule in cases {
            for action in [routeAction::add, routeAction::delete] {
                assert_eq!(
                    changeRoutingRule(timeout, &rule, action)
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
fn nativePolicyRuleSemanticsAreNotEmulated() {
    assert_eq!(
        changeRoutingRule(Duration::from_secs(1), &fixture(false), routeAction::add)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}
#[cfg(target_os = "linux")]
#[test]
#[ignore = "Explicit mapped-user fresh network namespace only"]
fn isolatedPolicyRuleControl() {
    use unifinet::system::{addressFamily, policy::listRoutingRules};
    assert_eq!(
        std::env::var("unifinetRuleControl").as_deref(),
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
        std::path::PathBuf::from(std::env::var("unifinetRuleOriginalNet").unwrap())
    );
    for ipv6 in [false, true] {
        let rule = fixture(ipv6);
        let timeout = Duration::from_secs(2);
        let family = if ipv6 {
            addressFamily::ipv6
        } else {
            addressFamily::ipv4
        };
        changeRoutingRule(timeout, &rule, routeAction::add).unwrap();
        let snapshot = listRoutingRules(family, timeout, 16384).unwrap();
        assert!(
            snapshot
                .records
                .iter()
                .any(|r| r.priority == Some(rule.priority)
                    && r.tableId == rule.tableId
                    && r.source == rule.source
                    && r.destination == rule.destination
                    && r.originProtocol == Some(4))
        );
        assert!(changeRoutingRule(timeout, &rule, routeAction::add).is_err());
        let mut wrong = rule.clone();
        wrong.tableId += 1;
        assert!(changeRoutingRule(timeout, &wrong, routeAction::delete).is_err());
        changeRoutingRule(timeout, &rule, routeAction::delete).unwrap();
        assert!(
            !listRoutingRules(family, timeout, 16384)
                .unwrap()
                .records
                .iter()
                .any(|r| r.priority == Some(rule.priority))
        );
        assert!(changeRoutingRule(timeout, &rule, routeAction::delete).is_err());
    }
}
