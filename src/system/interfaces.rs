//! Read-only address-bearing interface snapshots. No network configuration changes.
#![allow(non_snake_case, non_camel_case_types)]

use std::{io, net::IpAddr};

/// One IP address on an interface; names and indices are not persistent identities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct interfaceAddress {
    pub name: String,
    pub index: Option<u32>,
    pub address: IpAddr,
    pub isLoopback: bool,
    pub isPointToPoint: bool,
    /// A backend-reported link state, not internet connectivity.
    pub operationalState: &'static str,
    pub stateBasis: &'static str,
}

#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
fn translateInterface(native: if_addrs::Interface) -> interfaceAddress {
    let state = match native.oper_status {
        if_addrs::IfOperStatus::Up => "up",
        if_addrs::IfOperStatus::Down => "down",
        if_addrs::IfOperStatus::Testing => "testing",
        if_addrs::IfOperStatus::Unknown => "unknown",
        if_addrs::IfOperStatus::Dormant => "dormant",
        if_addrs::IfOperStatus::NotPresent => "notPresent",
        if_addrs::IfOperStatus::LowerLayerDown => "lowerLayerDown",
    };
    interfaceAddress {
        address: native.ip(),
        isLoopback: native.is_loopback(),
        isPointToPoint: native.is_p2p(),
        name: native.name,
        index: native.index,
        operationalState: state,
        stateBasis: if cfg!(windows) {
            "windowsIfOperStatus"
        } else {
            "posixRunningFlag"
        },
    }
}

/// Lists address-bearing interfaces visible to the calling process.
///
/// Interfaces without IP addresses may be absent. IPv6 scope IDs are not returned;
/// do not use these IP values alone to connect to a link-local peer. On POSIX,
/// a missing RUNNING flag becomes unknown, not a verified down state.
/// No outbound connections, probes, DNS requests or configuration changes are initiated.
pub fn listInterfaceAddresses() -> io::Result<Vec<interfaceAddress>> {
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    return Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Interface discovery backend is not implemented for this OS",
    ));
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    {
        let mut addresses: Vec<_> = if_addrs::get_if_addrs()?
            .into_iter()
            .map(translateInterface)
            .collect();
        addresses.sort_by(|left, right| {
            (&left.name, left.index, left.address).cmp(&(&right.name, right.index, right.address))
        });
        Ok(addresses)
    }
}

#[cfg(all(
    test,
    any(target_os = "linux", target_os = "windows", target_os = "macos")
))]
mod checks {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn preserveUnknownStateAndIpv6Loopback() {
        let native = if_addrs::Interface {
            name: "test".into(),
            index: Some(7),
            addr: if_addrs::IfAddr::V6(if_addrs::Ifv6Addr {
                ip: Ipv6Addr::LOCALHOST,
                netmask: Ipv6Addr::from(u128::MAX),
                prefixlen: 128,
                broadcast: None,
            }),
            oper_status: if_addrs::IfOperStatus::Unknown,
            is_p2p: false,
            #[cfg(windows)]
            adapter_name: "test-native-id".into(),
        };
        let address = translateInterface(native);
        assert_eq!(address.operationalState, "unknown");
        assert_eq!(address.address, IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(address.index, Some(7));
        assert!(address.isLoopback);
        assert!(!address.isPointToPoint);
    }
}
