#![cfg(feature = "routeInfo")]
#![allow(non_snake_case)]
use std::{io, time::Duration};
use unifinet::system::{addressFamily, policy::listRoutingRules};
#[test]
fn invalidQueryBoundsFailBeforeNativeAccess() {
    for (timeout, limit) in [
        (Duration::ZERO, 1),
        (Duration::MAX, 1),
        (Duration::from_secs(1), 0),
        (Duration::from_secs(1), 16385),
    ] {
        assert_eq!(
            listRoutingRules(addressFamily::ipv4, timeout, limit)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
#[cfg(target_os = "linux")]
#[test]
fn nativeFamilySnapshotsAndBoundedPages() {
    for family in [addressFamily::ipv4, addressFamily::ipv6] {
        let result = listRoutingRules(family, Duration::from_secs(2), 16384).unwrap();
        assert_eq!(result.provider, "linuxRtnetlinkRules");
        assert_eq!(result.family, family);
        assert!(!result.truncated);
        for row in &result.records {
            assert_eq!(row.source.address.is_ipv4(), family == addressFamily::ipv4);
            assert_eq!(
                row.destination.address.is_ipv4(),
                family == addressFamily::ipv4
            );
        }
        let limited = listRoutingRules(family, Duration::from_secs(2), 1).unwrap();
        assert!(limited.records.len() <= 1);
        // Two independent native snapshots can race with rule changes; do not compare contents.
        assert!(!limited.truncated || limited.records.len() == 1);
    }
}
#[cfg(not(target_os = "linux"))]
#[test]
fn nativeRuleInspectionIsExplicitlyUnsupported() {
    assert_eq!(
        listRoutingRules(addressFamily::ipv4, Duration::from_secs(1), 1)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "Explicit disposable user/network namespace only; modifies no host routing policy"]
fn isolatedNativeSelectorRoundtrip() {
    assert_eq!(
        std::env::var("unifinetPolicyProof").as_deref(),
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
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(30));
        std::process::exit(124);
    });
    for (family, flag, source, destination, prefixLength) in [
        (
            addressFamily::ipv4,
            "-4",
            "192.0.2.0/24",
            "198.51.100.0/24",
            24,
        ),
        (
            addressFamily::ipv6,
            "-6",
            "2001:db8:1::/64",
            "2001:db8:2::/64",
            64,
        ),
    ] {
        let output = std::process::Command::new("ip")
            .args([
                flag,
                "rule",
                "add",
                "priority",
                "12345",
                "from",
                source,
                "to",
                destination,
                "fwmark",
                "0x1234/0xffff",
                "iif",
                "lo",
                "oif",
                "lo",
                "uidrange",
                "0-0",
                "ipproto",
                "udp",
                "sport",
                "1000-2000",
                "dport",
                "443",
                "tun_id",
                "1234567890123456789",
                "table",
                "70000",
                "suppress_prefixlength",
                "0",
                "protocol",
                "static",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let output = std::process::Command::new("ip")
            .args([flag, "rule", "add", "priority", "100", "goto", "12345"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let snapshot = listRoutingRules(family, Duration::from_secs(2), 16384).unwrap();
        assert!(!snapshot.truncated);
        let row = snapshot
            .records
            .iter()
            .find(|row| row.priority == Some(12345))
            .unwrap();
        assert_eq!(row.tableId, 70000);
        assert_eq!(row.tunnelId, Some(1234567890123456789));
        assert_eq!(row.mark, Some(0x1234));
        assert_eq!(row.markMask, Some(0xffff));
        assert_eq!(row.inputInterfaceName.as_deref(), Some("lo"));
        assert_eq!(row.outputInterfaceName.as_deref(), Some("lo"));
        assert_eq!(row.userIdRange, Some(0..=0));
        assert_eq!(row.ipProtocol, Some(17));
        assert_eq!(row.sourcePortRange, Some(1000..=2000));
        assert_eq!(row.destinationPortRange, Some(443..=443));
        assert_eq!(row.source.prefixLength, prefixLength);
        assert_eq!(row.destination.prefixLength, prefixLength);
        assert_eq!(row.nativeAction, 1);
        assert_eq!(row.originProtocol, Some(4));
        assert_eq!(row.suppressPrefixLength, Some(0));
        let jump = snapshot
            .records
            .iter()
            .find(|row| row.priority == Some(100))
            .unwrap();
        assert_eq!(jump.nativeAction, 2);
        assert_eq!(jump.gotoPriority, Some(12345));
        let limited = listRoutingRules(family, Duration::from_secs(2), 1).unwrap();
        assert_eq!(limited.records.len(), 1);
        assert!(limited.truncated);
    }
}
