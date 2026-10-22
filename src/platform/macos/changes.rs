//! Native static route socket writes; byte models are exercised without native mutations.
#![allow(non_snake_case)]
use crate::{
    control::routes::{routeAction, routeChangeContext, routeSpec},
    platform::macosScope::scoped,
    system::routes::routeSnapshot,
};
use std::{io, net::IpAddr};
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn needsScope(route: &routeSpec) -> bool {
    [Some(route.destination), route.nextHop]
        .into_iter()
        .flatten()
        .any(|value| matches!(value,IpAddr::V6(value) if scoped(&value.octets())))
}
fn socketAddress(value: IpAddr, index: u16, mode: Option<bool>) -> io::Result<Vec<u8>> {
    match value {
        IpAddr::V4(value) => {
            let mut bytes = vec![0; 16];
            bytes[0] = 16;
            bytes[1] = 2;
            bytes[4..8].copy_from_slice(&value.octets());
            Ok(bytes)
        }
        IpAddr::V6(value) => {
            let mut bytes = vec![0; 28];
            bytes[0] = 28;
            bytes[1] = 30;
            bytes[8..24].copy_from_slice(&value.octets());
            if scoped(&value.octets()) {
                match mode {
                    Some(true) => {
                        if bytes[10..12] != [0, 0] {
                            return Err(invalid(
                                "Scoped address already contains ambiguous embedded bytes",
                            ));
                        }
                        bytes[10..12].copy_from_slice(&index.to_be_bytes());
                    }
                    Some(false) => bytes[24..28].copy_from_slice(&u32::from(index).to_ne_bytes()),
                    None => {
                        return Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "Native IPv6 scope mode required",
                        ));
                    }
                }
            }
            Ok(bytes)
        }
    }
}
fn linkAddress(index: u16) -> Vec<u8> {
    let mut bytes = vec![0; 20];
    bytes[0] = 20;
    bytes[1] = 18;
    bytes[2..4].copy_from_slice(&index.to_ne_bytes());
    bytes
}
fn request(route: &routeSpec, action: routeAction, mode: Option<bool>) -> io::Result<Vec<u8>> {
    let routeChangeContext::macos {
        interfaceIndex,
        interfaceScoped,
    } = route.context
    else {
        return Err(invalid("macOS route context required"));
    };
    let index = u16::try_from(interfaceIndex)
        .ok()
        .filter(|index| *index != 0)
        .ok_or_else(|| invalid("Invalid native route interface"))?;
    let width = if route.destination.is_ipv4() { 32 } else { 128 };
    if route.prefixLength > width {
        return Err(invalid("Invalid native prefix width"));
    }
    let host = route.prefixLength == width;
    let flags = 1u32
        | 0x800
        | if route.nextHop.is_some() { 2 } else { 0 }
        | if host { 4 } else { 0 }
        | if interfaceScoped { 0x1000000 } else { 0 };
    let mut bytes = vec![0; 92];
    bytes[2] = 5;
    bytes[3] = if action == routeAction::add { 1 } else { 2 };
    if interfaceScoped {
        bytes[4..6].copy_from_slice(&index.to_ne_bytes());
    }
    bytes[8..12].copy_from_slice(&flags.to_ne_bytes());
    let addressMask = 1u32 | 2 | 16 | if host { 0 } else { 4 };
    bytes[12..16].copy_from_slice(&addressMask.to_ne_bytes());
    bytes[20..24].copy_from_slice(&1i32.to_ne_bytes());
    bytes.extend(socketAddress(route.destination, index, mode)?);
    bytes.extend(match route.nextHop {
        Some(value) => socketAddress(value, index, mode)?,
        None => linkAddress(index),
    });
    if !host {
        let (length, offset) = if route.destination.is_ipv4() {
            (16, 4)
        } else {
            (28, 8)
        };
        let mut mask = vec![0u8; length];
        mask[0] = length as u8;
        for bit in 0..usize::from(route.prefixLength) {
            mask[offset + bit / 8] |= 0x80 >> (bit % 8);
        }
        bytes.extend(mask);
    }
    bytes.extend(linkAddress(index));
    let length =
        u16::try_from(bytes.len()).map_err(|_| invalid("Native route request too large"))?;
    bytes[..2].copy_from_slice(&length.to_ne_bytes());
    Ok(bytes)
}
fn verifyAdd(route: &routeSpec, snapshot: &routeSnapshot) -> io::Result<()> {
    let routeChangeContext::macos {
        interfaceIndex,
        interfaceScoped,
    } = route.context
    else {
        return Err(invalid("macOS route context required"));
    };
    if snapshot.truncated {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Incomplete native route preflight",
        ));
    }
    let exists = snapshot.records.iter().any(|row| {
        row.destination.address == route.destination
            && row.destination.prefixLength == route.prefixLength
            && (row.nativeFlags.unwrap_or(0) & 0x1000000 != 0) == interfaceScoped
            && (!interfaceScoped
                || row.directNextHop.as_ref().is_none_or(|hop| {
                    hop.interfaceIndex
                        .is_none_or(|index| index == interfaceIndex)
                }))
    });
    if exists {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "Native route key exists or its interface is ambiguous",
        ));
    }
    Ok(())
}
fn verifyDelete(route: &routeSpec, snapshot: &routeSnapshot) -> io::Result<()> {
    let routeChangeContext::macos {
        interfaceIndex,
        interfaceScoped,
    } = route.context
    else {
        return Err(invalid("macOS route context required"));
    };
    if snapshot.truncated {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Incomplete native route preflight",
        ));
    }
    let candidates = snapshot
        .records
        .iter()
        .filter(|row| {
            row.destination.address == route.destination
                && row.destination.prefixLength == route.prefixLength
                && (row.nativeFlags.unwrap_or(0) & 0x1000000 != 0) == interfaceScoped
                && (!interfaceScoped
                    || row
                        .directNextHop
                        .as_ref()
                        .is_some_and(|hop| hop.interfaceIndex == Some(interfaceIndex)))
        })
        .collect::<Vec<_>>();
    if candidates.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "No matching native route key",
        ));
    }
    if candidates.len() != 1 {
        return Err(invalid("Ambiguous native route deletion"));
    }
    let row = candidates[0];
    // Permit static route plus kernel interface/clone bookkeeping, not other policies/cache entries.
    let allowed = 1 | 2 | 4 | 0x100 | 0x800 | 0x10000 | 0x1000000 | 0x4000000;
    let flags = row.nativeFlags.unwrap_or(0);
    let destinationScopeMatches = !matches!(route.destination, IpAddr::V6(value) if scoped(&value.octets()))
        || row.destination.scopeId == Some(interfaceIndex);
    let exact = destinationScopeMatches
        && row.source.is_none()
        && row.nextHopId.is_none()
        && row.nextHops.is_empty()
        && flags & 0x800 != 0
        && flags & !allowed == 0
        && (flags & 2 != 0) == route.nextHop.is_some()
        && row.unhandledAttributes.iter().all(|id| *id == 1)
        && row.directNextHop.as_ref().is_some_and(|hop| {
            hop.interfaceIndex == Some(interfaceIndex)
                && hop.gateway.as_ref().map(|value| value.address) == route.nextHop
                && hop.gateway.as_ref().is_none_or(|value| {
                    !matches!(value.address,IpAddr::V6(value) if scoped(&value.octets()))
                        || value.scopeId == Some(interfaceIndex)
                })
        });
    if !exact {
        return Err(invalid(
            "Native route shape differs from static single-path selector",
        ));
    }
    Ok(())
}
#[cfg(target_os = "macos")]
pub(crate) fn changeRoute(
    deadline: std::time::Instant,
    route: &routeSpec,
    action: routeAction,
) -> io::Result<()> {
    use crate::{
        control::finishChange,
        platform::macosScope::scopeMode,
        system::{addressFamily, timeout::remaining},
    };
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    const _: () = assert!(
        std::mem::size_of::<libc::rt_msghdr>() == 92
            && std::mem::size_of::<libc::sockaddr_dl>() == 20
            && std::mem::offset_of!(libc::rt_msghdr, rtm_index) == 4
            && std::mem::offset_of!(libc::rt_msghdr, rtm_flags) == 8
            && std::mem::offset_of!(libc::rt_msghdr, rtm_addrs) == 12
            && std::mem::offset_of!(libc::rt_msghdr, rtm_seq) == 20
            && std::mem::offset_of!(libc::sockaddr_in, sin_addr) == 4
            && std::mem::offset_of!(libc::sockaddr_in6, sin6_addr) == 8
            && std::mem::offset_of!(libc::sockaddr_in6, sin6_scope_id) == 24
    );
    let mut attempted = false;
    let mut acknowledged = false;
    let result = (|| {
        remaining(deadline)?;
        let family = if route.destination.is_ipv4() {
            addressFamily::ipv4
        } else {
            addressFamily::ipv6
        };
        let snapshot = super::routes::listRoutes(family, deadline, 16384)?;
        match action {
            routeAction::add => verifyAdd(route, &snapshot)?,
            routeAction::delete => verifyDelete(route, &snapshot)?,
        }
        drop(snapshot);
        let mode = if needsScope(route) {
            Some(scopeMode()?)
        } else {
            None
        };
        let bytes = request(route, action, mode)?;
        let raw = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = unsafe { OwnedFd::from_raw_fd(raw) };
        if unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0
            || unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0
        {
            return Err(io::Error::last_os_error());
        }
        if let Some(before) = mode {
            if scopeMode()? != before {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Native scope mode changed before route write",
                ));
            }
        }
        remaining(deadline)?;
        attempted = true;
        let count = unsafe { libc::write(socket.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        if count as usize != bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "Incomplete native route write",
            ));
        }
        // XNU returns the route operation error from write; route(8) uses this acknowledgement.
        acknowledged = true;
        drop(socket);
        if let Some(before) = mode {
            if scopeMode()? != before {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Native scope mode changed during route write",
                ));
            }
        }
        if action == routeAction::add {
            let observed = super::routes::listRoutes(family, deadline, 16384)?;
            verifyDelete(route, &observed)?;
        }
        Ok(())
    })();
    finishChange(deadline, result, attempted, acknowledged)
}

#[cfg(test)]
mod checks {
    use super::*;
    use crate::{
        platform::macosRouting::addresses,
        system::{
            addressFamily,
            routes::{routeNextHop, routePrefix, routeRecord},
        },
    };
    fn fixture(destination: &str, prefixLength: u8, scoped: bool) -> routeSpec {
        routeSpec {
            destination: destination.parse().unwrap(),
            prefixLength,
            nextHop: None,
            context: routeChangeContext::macos {
                interfaceIndex: 7,
                interfaceScoped: scoped,
            },
        }
    }
    fn fields(bytes: &[u8]) -> [Option<&[u8]>; 32] {
        addresses(
            &bytes[92..],
            u32::from_ne_bytes(bytes[12..16].try_into().unwrap()),
        )
        .unwrap()
    }
    #[test]
    fn framingFlagsAndEveryPrefixMaskAreBoundedAndAligned() {
        for family in [addressFamily::ipv4, addressFamily::ipv6] {
            let width = if family == addressFamily::ipv4 {
                32
            } else {
                128
            };
            for prefix in 0..=width {
                for scoped in [false, true] {
                    let route = fixture(if width == 32 { "0.0.0.0" } else { "::" }, prefix, scoped);
                    for action in [routeAction::add, routeAction::delete] {
                        let bytes = request(&route, action, None).unwrap();
                        assert_eq!(
                            usize::from(u16::from_ne_bytes(bytes[..2].try_into().unwrap())),
                            bytes.len()
                        );
                        assert_eq!(bytes[2], 5);
                        assert_eq!(bytes[3], if action == routeAction::add { 1 } else { 2 });
                        assert_eq!(bytes.len() % 4, 0);
                        assert_eq!(
                            u16::from_ne_bytes(bytes[4..6].try_into().unwrap()),
                            if scoped { 7 } else { 0 }
                        );
                        let flags = u32::from_ne_bytes(bytes[8..12].try_into().unwrap());
                        assert_eq!(flags & 2, 0);
                        assert_ne!(flags & 0x800, 0);
                        assert_eq!(flags & 0x1000000 != 0, scoped);
                        assert_eq!(flags & 4 != 0, prefix == width);
                        assert!(bytes[28..92].iter().all(|byte| *byte == 0));
                        let slots = fields(&bytes);
                        assert_eq!(slots[1].unwrap()[1], 18);
                        assert_eq!(slots[4].unwrap()[1], 18);
                        assert_eq!(
                            u16::from_ne_bytes(slots[4].unwrap()[2..4].try_into().unwrap()),
                            7
                        );
                        if prefix == width {
                            assert!(slots[2].is_none());
                        } else {
                            let mask = slots[2].unwrap();
                            let offset = if width == 32 { 4 } else { 8 };
                            for bit in 0..usize::from(width) {
                                assert_eq!(
                                    mask[offset + bit / 8] & (0x80 >> (bit % 8)) != 0,
                                    bit < usize::from(prefix)
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    #[test]
    fn scopedGatewayEncodingIsExplicitAndDoesNotAlterCallerAddress() {
        let mut route = fixture("2001:db8::", 64, false);
        route.nextHop = Some("fe80::1".parse().unwrap());
        assert!(needsScope(&route));
        assert!(request(&route, routeAction::add, None).is_err());
        for mode in [false, true] {
            let bytes = request(&route, routeAction::add, Some(mode)).unwrap();
            let slots = fields(&bytes);
            let gateway = slots[1].unwrap();
            assert_eq!(gateway[1], 30);
            assert_ne!(u32::from_ne_bytes(bytes[8..12].try_into().unwrap()) & 2, 0);
            assert_eq!(
                gateway[10..12],
                if mode { 7u16.to_be_bytes() } else { [0, 0] }
            );
            assert_eq!(
                u32::from_ne_bytes(gateway[24..28].try_into().unwrap()),
                if mode { 0 } else { 7 }
            );
            assert_eq!(route.nextHop, Some("fe80::1".parse().unwrap()));
        }
        route.nextHop = Some("fe80:1234::1".parse().unwrap());
        assert!(request(&route, routeAction::add, Some(true)).is_err());
        assert!(request(&fixture("::", 129, false), routeAction::add, None).is_err());
        let mut bad = fixture("198.51.100.0", 24, false);
        bad.context = routeChangeContext::macos {
            interfaceIndex: 65536,
            interfaceScoped: true,
        };
        assert!(request(&bad, routeAction::add, None).is_err());
    }
    #[test]
    fn deletionRejectsWrongGatewayScopeAndUnmodeledPolicies() {
        let route = fixture("198.51.100.0", 24, false);
        let row = routeRecord {
            destination: routePrefix {
                address: route.destination,
                prefixLength: 24,
                scopeId: None,
            },
            source: None,
            preferredSource: None,
            tableId: None,
            metric: None,
            nativeKind: None,
            nativeProtocol: None,
            nativeScope: None,
            nativeFlags: Some(0x801),
            typeOfService: None,
            nextHopId: None,
            directNextHop: Some(routeNextHop {
                interfaceIndex: Some(7),
                gateway: None,
                weight: None,
                nativeHops: None,
                nativeFlags: None,
                unhandledAttributes: Vec::new(),
            }),
            nextHops: Vec::new(),
            unhandledAttributes: vec![1],
        };
        let good = routeSnapshot {
            provider: "fixture",
            family: addressFamily::ipv4,
            records: vec![row.clone()],
            truncated: false,
        };
        verifyDelete(&route, &good).unwrap();
        assert_eq!(
            verifyAdd(&route, &good).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        let mut empty = good.clone();
        empty.records.clear();
        verifyAdd(&route, &empty).unwrap();
        empty.truncated = true;
        assert!(verifyAdd(&route, &empty).is_err());
        let mut bad = good.clone();
        bad.truncated = true;
        assert!(verifyDelete(&route, &bad).is_err());
        let mut bad = good.clone();
        bad.records.push(row.clone());
        assert!(verifyDelete(&route, &bad).is_err());
        let mut bad = good.clone();
        bad.records[0].nativeFlags = Some(0x809);
        assert!(verifyDelete(&route, &bad).is_err());
        let mut bad = good.clone();
        bad.records[0].unhandledAttributes.push(3);
        assert!(verifyDelete(&route, &bad).is_err());
        let mut bad = good.clone();
        bad.records[0]
            .directNextHop
            .as_mut()
            .unwrap()
            .interfaceIndex = Some(8);
        assert!(verifyDelete(&route, &bad).is_err());
        let mut wrong = route.clone();
        wrong.nextHop = Some("192.0.2.1".parse().unwrap());
        assert!(verifyDelete(&wrong, &good).is_err());
        let mut bad = good.clone();
        bad.records[0].nativeFlags = Some(0x1000801);
        assert!(verifyDelete(&route, &bad).is_err());
    }
}
