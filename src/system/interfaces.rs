//! Read-only address-bearing interface snapshots. No network configuration changes.
#![allow(non_snake_case, non_camel_case_types)]

use std::{io, net::IpAddr};

/// One IP address on an interface; names and indices are not persistent identities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct interfaceAddress {
    pub name: String,
    pub index: Option<u32>,
    pub address: IpAddr,
    /// Backend-reported mask; the backend can substitute zero when unavailable on POSIX.
    pub subnetMask: IpAddr,
    /// Present only when the reported prefix and contiguous mask agree.
    pub prefixLength: Option<u8>,
    /// Backend-reported broadcast address; never synthesized from the subnet.
    pub broadcastAddress: Option<IpAddr>,
    pub isLoopback: bool,
    pub isPointToPoint: bool,
    /// A backend-reported link state, not internet connectivity.
    pub operationalState: &'static str,
    pub stateBasis: &'static str,
}

#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
fn translateInterface(native: if_addrs::Interface) -> interfaceAddress {
    let (subnetMask, nativePrefix, broadcastAddress, width, bits) = match &native.addr {
        if_addrs::IfAddr::V4(value) => (
            IpAddr::V4(value.netmask),
            value.prefixlen,
            value.broadcast.map(IpAddr::V4),
            32u32,
            u128::from(u32::from(value.netmask)),
        ),
        if_addrs::IfAddr::V6(value) => (
            IpAddr::V6(value.netmask),
            value.prefixlen,
            value.broadcast.map(IpAddr::V6),
            128u32,
            u128::from(value.netmask),
        ),
    };
    let prefixLength = if u32::from(nativePrefix) <= width {
        let hostBits = width - u32::from(nativePrefix);
        let fullMask = u128::MAX >> (128 - width);
        let expected = if nativePrefix == 0 {
            0
        } else {
            fullMask & (u128::MAX << hostBits)
        };
        (bits == expected).then_some(nativePrefix)
    } else {
        None
    };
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
        subnetMask,
        prefixLength,
        broadcastAddress,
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
    fn prefixAndBroadcastRemainBackendEvidence() {
        use std::net::Ipv4Addr;
        for (mask, prefix, expected) in [
            ("255.255.255.0", 24, Some(24)),
            ("0.0.0.0", 0, Some(0)),
            ("255.255.255.255", 32, Some(32)),
            ("255.0.255.0", 16, None),
            ("255.255.255.0", 16, None),
            ("255.255.255.0", 33, None),
        ] {
            let native = if_addrs::Interface {
                name: "test".into(),
                index: Some(7),
                addr: if_addrs::IfAddr::V4(if_addrs::Ifv4Addr {
                    ip: Ipv4Addr::new(192, 0, 2, 1),
                    netmask: mask.parse().unwrap(),
                    prefixlen: prefix,
                    broadcast: Some(Ipv4Addr::new(192, 0, 2, 255)),
                }),
                oper_status: if_addrs::IfOperStatus::Unknown,
                is_p2p: false,
                #[cfg(windows)]
                adapter_name: "test-native-id".into(),
            };
            let result = translateInterface(native);
            assert_eq!(result.prefixLength, expected);
            assert_eq!(result.subnetMask, mask.parse::<IpAddr>().unwrap());
            assert_eq!(
                result.broadcastAddress,
                Some("192.0.2.255".parse().unwrap())
            );
        }
    }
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
        for (mask, prefix, expected) in [
            (0u128, 0u8, Some(0)),
            (u128::MAX << 64, 64, Some(64)),
            (u128::MAX, 128, Some(128)),
            (u128::MAX, 129, None),
            (1, 1, None),
        ] {
            let mut fixture = native.clone();
            if let if_addrs::IfAddr::V6(value) = &mut fixture.addr {
                value.netmask = Ipv6Addr::from(mask);
                value.prefixlen = prefix;
            }
            assert_eq!(translateInterface(fixture).prefixLength, expected);
        }
        let address = translateInterface(native);
        assert_eq!(address.operationalState, "unknown");
        assert_eq!(address.address, IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(address.index, Some(7));
        assert_eq!(address.prefixLength, Some(128));
        assert_eq!(address.subnetMask, IpAddr::V6(Ipv6Addr::from(u128::MAX)));
        assert_eq!(address.broadcastAddress, None);
        assert!(address.isLoopback);
        assert!(!address.isPointToPoint);
    }
}

/// Native address location, separate from the legacy subnet/state snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct scopedInterfaceAddress {
    pub name: String,
    /// Native family-specific interface index; POSIX uses a separate, potentially racy lookup.
    pub index: Option<u32>,
    pub address: IpAddr,
    /// Native IPv6 scope, including reported zero. None for IPv4 or unavailable data.
    pub scopeId: Option<u32>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct scopedInterfaceSnapshot {
    pub provider: &'static str,
    pub records: Vec<scopedInterfaceAddress>,
    pub truncated: bool,
}
/// Reads native scoped address records without joining a second address snapshot.
/// Output is bounded; native enumeration can allocate and block before returning.
/// No settings changes, probes or interface-index-to-zone guesses are made.
pub fn listScopedInterfaceAddresses(maxRecords: usize) -> io::Result<scopedInterfaceSnapshot> {
    if maxRecords == 0 || maxRecords > 16384 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Scoped address query requires 1..=16384 records",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::addresses::listAddresses(maxRecords)
    }
    #[cfg(target_os = "windows")]
    {
        crate::platform::windows::addresses::listAddresses(maxRecords)
    }
    #[cfg(target_os = "macos")]
    {
        crate::platform::macos::addresses::listAddresses(maxRecords)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Native scoped interface addresses are not implemented for this OS",
        ))
    }
}
