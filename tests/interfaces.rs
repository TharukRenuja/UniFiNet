#![cfg(feature = "interfaces")]
#![allow(non_snake_case)]
use unifinet::system::interfaces::listScopedInterfaceAddresses;
#[test]
fn scopedAddressLimitsFailBeforeNativeCalls() {
    for limit in [0, 16385] {
        assert_eq!(
            listScopedInterfaceAddresses(limit).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }
}
#[cfg(target_os = "linux")]
#[test]
fn nativeScopedAddressSnapshotIsBoundedAndPreservesLoopback() {
    let snapshot = listScopedInterfaceAddresses(16384).unwrap();
    assert_eq!(snapshot.provider, "linuxGetifaddrs");
    assert!(!snapshot.truncated);
    assert!(
        snapshot
            .records
            .iter()
            .any(|row| row.address == std::net::Ipv4Addr::LOCALHOST && row.scopeId.is_none())
    );
    assert!(
        snapshot
            .records
            .iter()
            .all(|row| !row.name.is_empty() && (row.address.is_ipv6() == row.scopeId.is_some()))
    );
    let limited = listScopedInterfaceAddresses(1).unwrap();
    assert_eq!(limited.records.len(), 1);
    assert_eq!(limited.truncated, snapshot.records.len() > 1);
}
#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
#[test]
fn missingScopedProviderIsExplicit() {
    assert_eq!(
        listScopedInterfaceAddresses(1).unwrap_err().kind(),
        std::io::ErrorKind::Unsupported
    );
}

#[cfg(target_os = "windows")]
#[test]
fn nativeWindowsScopedAddressesRetainFamilyAndLimits() {
    let result = listScopedInterfaceAddresses(16384).unwrap();
    assert_eq!(result.provider, "windowsAdaptersUnicast");
    assert!(!result.truncated);
    assert!(
        result
            .records
            .iter()
            .all(|row| !row.name.is_empty() && row.address.is_ipv6() == row.scopeId.is_some())
    );
    let limited = listScopedInterfaceAddresses(1).unwrap();
    assert!(limited.records.len() <= 1);
}

#[cfg(target_os = "macos")]
#[test]
fn nativeMacScopedAddressesPreserveFamiliesAndLimits() {
    let snapshot = listScopedInterfaceAddresses(16384).unwrap();
    assert_eq!(snapshot.provider, "macosGetifaddrs");
    assert!(!snapshot.truncated);
    assert!(
        snapshot
            .records
            .iter()
            .all(|row| !row.name.is_empty() && row.address.is_ipv6() == row.scopeId.is_some())
    );
    assert!(listScopedInterfaceAddresses(1).unwrap().records.len() <= 1);
}
