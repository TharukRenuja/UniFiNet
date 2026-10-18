//! Read-only native link metadata and simplified routes; not a forwarding predictor.
#![allow(non_snake_case, non_camel_case_types)]
use std::{io, net::IpAddr};

/// A link visible to the current process, including links without IP addresses.
/// Names/indices are transient and MTU is local link MTU, not remote path MTU.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct interfaceLink {
    pub index: u32,
    pub name: String,
    pub mtu: u32,
    pub macAddress: Option<String>,
}

/// A simplified route row. No table ID, metric, policy rules or multipath weights.
/// IPv6 gateway scope is supplied by interfaceIndex, not encoded in IpAddr.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct routeSummary {
    pub interfaceIndex: u32,
    pub destination: IpAddr,
    pub prefixLength: u8,
    pub gateway: Option<IpAddr>,
    pub isDefault: bool,
}

#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
fn translateRoute(native: getifs::IpRoute) -> routeSummary {
    routeSummary {
        interfaceIndex: native.index(),
        destination: native.destination().network(),
        prefixLength: native.destination().prefix_len(),
        gateway: native.gateway(),
        isDefault: native.is_default(),
    }
}

/// Enumerates link metadata using getifs native OS calls, with no outbound probes.
/// Errors retain io::Error; unavailable hardware addresses remain None.
pub fn listInterfaceLinks() -> io::Result<Vec<interfaceLink>> {
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    {
        getifs::interfaces().map(|links| {
            links
                .into_iter()
                .map(|link| interfaceLink {
                    index: link.index(),
                    name: link.name().to_string(),
                    mtu: link.mtu(),
                    macAddress: link.mac_addr().map(|address| address.to_string()),
                })
                .collect()
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Link inventory backend is unavailable for this OS",
    ))
}

/// Returns getifs route summaries, not a complete kernel routing/policy snapshot.
///
/// Linux omits custom policy tables, source/TOS constraints, rejecting routes and
/// cross-family gateways. Multipath rows are flattened. macOS excludes non-UP routes.
/// Windows treats ERROR_NOT_FOUND as empty for that family. Default rows do not
/// establish the route the kernel will select for any particular destination.
pub fn listRouteSummaries() -> io::Result<Vec<routeSummary>> {
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    {
        getifs::route_table().map(|routes| routes.into_iter().map(translateRoute).collect())
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Route inventory backend is unavailable for this OS",
    ))
}

#[cfg(all(
    test,
    any(target_os = "linux", target_os = "windows", target_os = "macos")
))]
mod checks {
    use super::*;
    #[test]
    fn routeFamiliesAndScope() {
        let ipv4 = getifs::Ipv4Route::new(
            7,
            "0.0.0.0/0".parse().unwrap(),
            Some("192.0.2.1".parse().unwrap()),
        );
        let ipv6 = getifs::Ipv6Route::new(
            9,
            "2001:db8::/64".parse().unwrap(),
            Some("fe80::1".parse().unwrap()),
        );
        let default = translateRoute(ipv4.into());
        assert!(default.isDefault);
        assert_eq!(default.prefixLength, 0);
        assert_eq!(default.interfaceIndex, 7);
        let scoped = translateRoute(ipv6.into());
        assert!(!scoped.isDefault);
        assert_eq!(scoped.prefixLength, 64);
        assert_eq!(scoped.interfaceIndex, 9);
        assert_eq!(scoped.gateway, Some("fe80::1".parse().unwrap()));
    }
}
