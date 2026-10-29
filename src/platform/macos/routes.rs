//! Public routing-table records. Flags and omitted sockaddr slots remain provider-specific.
#![allow(non_snake_case)]
use crate::{
    platform::{macosRouting::addresses, macosScope::ipv6Address},
    system::{
        addressFamily,
        routes::{routeGateway, routeNextHop, routePrefix, routeRecord},
    },
};
use std::{
    io,
    net::{IpAddr, Ipv4Addr},
};
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn address(bytes: &[u8], scopeMode: Option<bool>) -> io::Result<(IpAddr, Option<u32>)> {
    match bytes.get(1) {
        Some(2) if bytes.len() >= 8 => Ok((
            Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]).into(),
            None,
        )),
        Some(30) if bytes.len() >= 28 => {
            let (address, scope) = ipv6Address(
                bytes[8..24].try_into().unwrap(),
                u32::from_ne_bytes(bytes[24..28].try_into().unwrap()),
                scopeMode,
            )?;
            Ok((address.into(), scope))
        }
        Some(2 | 30) => Err(invalid("Truncated IP route sockaddr")),
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Non-IP route address",
        )),
    }
}
fn prefix(mask: &[u8], family: addressFamily) -> io::Result<u8> {
    let (offset, width, nativeFamily) = if family == addressFamily::ipv4 {
        (4, 4, 2)
    } else {
        (8, 16, 30)
    };
    // Native radix masks can fill skipped sockaddr header bytes with ones.
    if mask.len() > 1 && ![0, nativeFamily, 255].contains(&mask[1]) {
        return Err(invalid("Route mask family mismatch"));
    }
    let mut ones = 0u8;
    let mut zero = false;
    for index in 0..width {
        let value = *mask.get(offset + index).unwrap_or(&0);
        for bit in (0..8).rev() {
            if value & (1 << bit) == 0 {
                zero = true;
            } else {
                if zero {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "Non-contiguous native route mask cannot be represented as a prefix",
                    ));
                }
                ones += 1;
            }
        }
    }
    Ok(ones)
}
fn linkIndex(bytes: &[u8]) -> io::Result<u32> {
    if bytes.len() < 8 || bytes[1] != 18 {
        return Err(invalid("Invalid native route link sockaddr"));
    }
    if 8 + bytes[5] as usize + bytes[6] as usize + bytes[7] as usize > bytes.len() {
        return Err(invalid("Route link data exceeds sockaddr"));
    }
    Ok(u16::from_ne_bytes([bytes[2], bytes[3]]) as u32)
}
fn translate(
    payload: &[u8],
    mask: u32,
    index: u32,
    flags: u32,
    family: addressFamily,
    scopeMode: Option<bool>,
) -> io::Result<routeRecord> {
    let fields = addresses(payload, mask)?;
    let (destination, scopeId) = address(
        fields[0].ok_or_else(|| invalid("Route destination missing"))?,
        scopeMode,
    )?;
    if destination.is_ipv4() != (family == addressFamily::ipv4) {
        return Err(invalid("Route destination family mismatch"));
    }
    let prefixLength = if flags & 4 != 0 {
        if destination.is_ipv4() { 32 } else { 128 }
    } else {
        prefix(
            fields[2].ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Native non-host route mask is missing",
                )
            })?,
            family,
        )?
    };
    let mut interfaceIndex = (index != 0).then_some(index);
    let mut unhandledAttributes = Vec::new();
    let mut mergeIndex = |value: u32, slot: u16| {
        if value == 0 {
            return;
        }
        // rtm_index identifies the route interface; link-layer indices can differ.
        if interfaceIndex.is_some_and(|index| index != value) {
            unhandledAttributes.push(slot);
        } else {
            interfaceIndex = Some(value);
        }
    };
    if let Some(ifp) = fields[4] {
        mergeIndex(linkIndex(ifp)?, 4);
    }
    let gateway = if let Some(value) = fields[1] {
        if value.get(1) == Some(&18) {
            mergeIndex(linkIndex(value)?, 1);
            // Link-layer bytes are outside routeGateway's IP model; expose the omission.
            if value[6] != 0 {
                unhandledAttributes.push(1);
            }
            None
        } else {
            let (address, scopeId) = address(value, scopeMode)?;
            Some(routeGateway { address, scopeId })
        }
    } else {
        None
    };
    for (slot, value) in fields.iter().enumerate() {
        if value.is_some() && ![0, 1, 2, 4].contains(&slot) {
            unhandledAttributes.push(slot as u16);
        }
    }
    unhandledAttributes.sort_unstable();
    unhandledAttributes.dedup();
    Ok(routeRecord {
        destination: routePrefix {
            address: destination,
            prefixLength,
            scopeId,
        },
        source: None,
        preferredSource: None,
        tableId: None,
        metric: None,
        nativeKind: None,
        nativeProtocol: None,
        nativeScope: None,
        nativeFlags: Some(flags),
        typeOfService: None,
        nextHopId: None,
        directNextHop: (gateway.is_some() || interfaceIndex.is_some()).then_some(routeNextHop {
            interfaceIndex,
            gateway,
            weight: None,
            nativeHops: None,
            nativeFlags: None,
            unhandledAttributes: Vec::new(),
        }),
        nextHops: Vec::new(),
        unhandledAttributes,
    })
}
#[cfg(target_os = "macos")]
pub(crate) fn listRoutes(
    family: addressFamily,
    deadline: std::time::Instant,
    limit: usize,
) -> io::Result<crate::system::routes::routeSnapshot> {
    use crate::{
        platform::{
            macosRouting::{messageHeader, readRouting},
            macosScope::scopeMode,
        },
        system::{routes::routeSnapshot, timeout::remaining},
    };
    let before = scopeMode()?;
    let nativeFamily = if family == addressFamily::ipv4 {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let bytes = readRouting(
        [
            libc::CTL_NET,
            libc::PF_ROUTE,
            0,
            nativeFamily,
            libc::NET_RT_DUMP,
            0,
        ],
        deadline,
    )?;
    if scopeMode()? != before {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "Native scope mode changed during route query",
        ));
    }
    let mut records = Vec::new();
    let mut offset = 0;
    let mut truncated = false;
    while offset < bytes.len() {
        remaining(deadline)?;
        let (length, kind) = messageHeader(&bytes[offset..])?;
        if kind != libc::RTM_GET as u8 || length < std::mem::size_of::<libc::rt_msghdr>() {
            return Err(invalid("Unexpected native route message"));
        }
        let header = unsafe {
            bytes
                .as_ptr()
                .add(offset)
                .cast::<libc::rt_msghdr>()
                .read_unaligned()
        };
        if header.rtm_errno != 0 {
            if header.rtm_errno < 0 {
                return Err(invalid("Invalid native route error code"));
            }
            return Err(io::Error::from_raw_os_error(header.rtm_errno));
        }
        if records.len() == limit {
            truncated = true;
            break;
        }
        records.push(translate(
            &bytes[offset + std::mem::size_of::<libc::rt_msghdr>()..offset + length],
            header.rtm_addrs as u32,
            header.rtm_index as u32,
            header.rtm_flags as u32,
            family,
            Some(before),
        )?);
        offset += length;
    }
    remaining(deadline)?;
    Ok(routeSnapshot {
        provider: "macosRoutingTable",
        family,
        records,
        truncated,
    })
}
fn lookupRequest(
    destination: IpAddr,
    interfaceIndex: Option<u16>,
    pid: i32,
    sequence: i32,
) -> Vec<u8> {
    let mut bytes = vec![0; 92];
    bytes[2] = 5;
    bytes[3] = 4;
    if let Some(index) = interfaceIndex {
        bytes[4..6].copy_from_slice(&index.to_ne_bytes());
    }
    let flags = 5u32
        | if interfaceIndex.is_some() {
            0x1000000
        } else {
            0
        };
    bytes[8..12].copy_from_slice(&flags.to_ne_bytes());
    bytes[12..16].copy_from_slice(&17u32.to_ne_bytes());
    bytes[16..20].copy_from_slice(&pid.to_ne_bytes());
    bytes[20..24].copy_from_slice(&sequence.to_ne_bytes());
    match destination {
        IpAddr::V4(value) => {
            bytes.extend([16, 2, 0, 0]);
            bytes.extend(value.octets());
            bytes.extend([0; 8]);
        }
        IpAddr::V6(value) => {
            bytes.extend([28, 30, 0, 0, 0, 0, 0, 0]);
            bytes.extend(value.octets());
            bytes.extend([0; 4]);
        }
    }
    bytes.extend([20, 18]);
    bytes.extend([0; 18]);
    let length = bytes.len() as u16;
    bytes[..2].copy_from_slice(&length.to_ne_bytes());
    bytes
}
fn lookupReply(
    bytes: &[u8],
    pid: i32,
    sequence: i32,
    family: addressFamily,
    scopeMode: Option<bool>,
) -> io::Result<Option<routeRecord>> {
    let (length, kind) = crate::platform::macosRouting::messageHeader(bytes)?;
    if length != bytes.len() {
        return Err(invalid(
            "Native route lookup has inconsistent message framing",
        ));
    }
    if kind != 4 {
        return Ok(None);
    }
    if length < 92 {
        return Err(invalid("Truncated native route lookup header"));
    }
    if i32::from_ne_bytes(bytes[16..20].try_into().unwrap()) != pid
        || i32::from_ne_bytes(bytes[20..24].try_into().unwrap()) != sequence
    {
        return Ok(None);
    }
    let error = i32::from_ne_bytes(bytes[24..28].try_into().unwrap());
    if error < 0 {
        return Err(invalid("Invalid native route lookup error"));
    }
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error));
    }
    translate(
        &bytes[92..],
        u32::from_ne_bytes(bytes[12..16].try_into().unwrap()),
        u16::from_ne_bytes(bytes[4..6].try_into().unwrap()) as u32,
        u32::from_ne_bytes(bytes[8..12].try_into().unwrap()),
        family,
        scopeMode,
    )
    .map(Some)
}
#[cfg(target_os = "macos")]
pub(crate) fn lookupRoute(
    destination: IpAddr,
    interfaceIndex: Option<u32>,
    deadline: std::time::Instant,
) -> io::Result<crate::system::routes::routeLookup> {
    use crate::{platform::macosScope::scopeMode, system::timeout::remaining};
    use std::{
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
        sync::atomic::{AtomicU32, Ordering},
    };
    #[allow(non_upper_case_globals)]
    static nextSequence: AtomicU32 = AtomicU32::new(1);
    remaining(deadline)?;
    let interfaceIndex = interfaceIndex.map(u16::try_from).transpose().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Route interface exceeds macOS header width",
        )
    })?;
    let before = scopeMode()?;
    let raw = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let fd = socket.as_raw_fd();
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0
        || unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let pid = unsafe { libc::getpid() };
    let sequence = nextSequence.fetch_add(1, Ordering::Relaxed) as i32;
    let request = lookupRequest(destination, interfaceIndex, pid, sequence);
    remaining(deadline)?;
    let written = unsafe { libc::write(fd, request.as_ptr().cast(), request.len()) };
    if written < 0 {
        return Err(io::Error::last_os_error());
    }
    if written as usize != request.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "Incomplete native route lookup write",
        ));
    }
    let family = if destination.is_ipv4() {
        addressFamily::ipv4
    } else {
        addressFamily::ipv6
    };
    let mut bytes = vec![0u8; 65536];
    for _ in 0..64 {
        loop {
            let timeout = remaining(deadline)?
                .as_millis()
                .saturating_add(1)
                .min(i32::MAX as u128) as i32;
            let mut descriptor = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let status = unsafe { libc::poll(&mut descriptor, 1, timeout) };
            if status < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if status == 0 {
                continue;
            }
            if descriptor.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                return Err(io::Error::other("Native route lookup socket failed"));
            }
            break;
        }
        let count = unsafe { libc::recv(fd, bytes.as_mut_ptr().cast(), bytes.len(), 0) };
        if count < 0 {
            let error = io::Error::last_os_error();
            if matches!(
                error.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) {
                continue;
            }
            return Err(error);
        }
        if let Some(route) = lookupReply(
            &bytes[..count as usize],
            pid,
            sequence,
            family,
            Some(before),
        )? {
            if scopeMode()? != before {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Native scope mode changed during route lookup",
                ));
            }
            remaining(deadline)?;
            return Ok(crate::system::routes::routeLookup {
                provider: "macosRoutingSocketLookup",
                destination,
                selectedSource: None,
                route,
            });
        }
    }
    Err(io::Error::other(
        "Native route lookup exceeded unrelated-message bound",
    ))
}

#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn lookupFramesPreserveIdentityErrorsAndFamilies() {
        for destination in [
            "192.0.2.1".parse::<IpAddr>().unwrap(),
            "2001:db8::1".parse().unwrap(),
        ] {
            let family = if destination.is_ipv4() {
                addressFamily::ipv4
            } else {
                addressFamily::ipv6
            };
            let scoped = lookupRequest(destination, Some(65535), 42, 7);
            assert_eq!(u16::from_ne_bytes(scoped[4..6].try_into().unwrap()), 65535);
            assert_eq!(
                u32::from_ne_bytes(scoped[8..12].try_into().unwrap()) & 0x1000000,
                0x1000000
            );
            let mut bytes = lookupRequest(destination, None, 42, 7);
            bytes[4..6].copy_from_slice(&9u16.to_ne_bytes());
            let result = lookupReply(&bytes, 42, 7, family, Some(false))
                .unwrap()
                .unwrap();
            assert_eq!(result.destination.address, destination);
            assert_eq!(
                result.destination.prefixLength,
                if destination.is_ipv4() { 32 } else { 128 }
            );
            assert_eq!(result.directNextHop.unwrap().interfaceIndex, Some(9));
            assert!(
                lookupReply(&bytes, 41, 7, family, Some(false))
                    .unwrap()
                    .is_none()
            );
            assert!(
                lookupReply(&bytes, 42, 8, family, Some(false))
                    .unwrap()
                    .is_none()
            );
            let wrongFamily = if destination.is_ipv4() {
                addressFamily::ipv6
            } else {
                addressFamily::ipv4
            };
            assert!(lookupReply(&bytes, 42, 7, wrongFamily, Some(false)).is_err());
            for length in 0..bytes.len() {
                assert!(lookupReply(&bytes[..length], 42, 7, family, Some(false)).is_err());
            }
            bytes.extend([0; 4]);
            assert!(lookupReply(&bytes, 42, 7, family, Some(false)).is_err());
            bytes.truncate(bytes.len() - 4);
            bytes[24..28].copy_from_slice(&51i32.to_ne_bytes());
            assert_eq!(
                lookupReply(&bytes, 42, 7, family, Some(false))
                    .unwrap_err()
                    .raw_os_error(),
                Some(51)
            );
            bytes[24..28].copy_from_slice(&(-1i32).to_ne_bytes());
            assert!(lookupReply(&bytes, 42, 7, family, Some(false)).is_err());
            bytes[3] = 14;
            assert!(
                lookupReply(&bytes, 42, 7, family, Some(false))
                    .unwrap()
                    .is_none()
            );
        }
    }

    fn fixture(host: bool) -> (Vec<u8>, u32, u32) {
        let mut destination = vec![16, 2, 0, 0, 192, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut gateway = vec![8, 18, 0, 0, 6, 0, 0, 0];
        gateway[2..4].copy_from_slice(&7u16.to_ne_bytes());
        destination.extend(gateway);
        if !host {
            destination.extend([7, 0, 0, 0, 255, 255, 255, 0]);
        }
        (
            destination,
            if host { 3 } else { 7 },
            if host { 4 } else { 0 },
        )
    }
    #[test]
    fn prefixesAndUnknownPolicyFieldsRemainExplicit() {
        for host in [false, true] {
            let (payload, mask, flags) = fixture(host);
            let row = translate(&payload, mask, 7, flags, addressFamily::ipv4, None).unwrap();
            assert_eq!(row.destination.prefixLength, if host { 32 } else { 24 });
            assert_eq!(row.directNextHop.unwrap().interfaceIndex, Some(7));
            assert_eq!(row.nativeFlags, Some(flags));
            assert_eq!(row.metric, None);
            assert_eq!(row.tableId, None);
        }
        assert_eq!(prefix(&[], addressFamily::ipv4).unwrap(), 0);
        assert!(prefix(&[6, 0, 0, 0, 255, 1], addressFamily::ipv4).is_err());
    }
    #[test]
    fn defaultIpGatewaysAndScopedIpv6RemainNative() {
        let mut payload = vec![16, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        payload.extend([16, 2, 0, 0, 192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
        payload.extend([0, 0, 0, 0]);
        let row = translate(&payload, 7, 0, 2, addressFamily::ipv4, None).unwrap();
        assert_eq!(row.destination.prefixLength, 0);
        let path = row.directNextHop.unwrap();
        assert_eq!(path.interfaceIndex, None);
        assert_eq!(path.gateway.unwrap().address.to_string(), "192.0.2.1");
        let mut payload = vec![0; 28];
        payload[0] = 28;
        payload[1] = 30;
        let mut gateway = vec![0; 28];
        gateway[0] = 28;
        gateway[1] = 30;
        gateway[8..24]
            .copy_from_slice(&"fe80:7::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
        payload.extend(gateway);
        payload.extend([0, 0, 0, 0]);
        let row = translate(&payload, 7, 7, 2, addressFamily::ipv6, Some(true)).unwrap();
        assert_eq!(row.destination.prefixLength, 0);
        let gateway = row.directNextHop.unwrap().gateway.unwrap();
        assert_eq!(gateway.address.to_string(), "fe80::1");
        assert_eq!(gateway.scopeId, Some(7));
        assert!(translate(&payload, 7, 7, 2, addressFamily::ipv6, None).is_err());
    }
    #[test]
    fn compactIpv6MaskAndOmittedAttributesAreVisible() {
        let mut payload = vec![0; 28];
        payload[0] = 28;
        payload[1] = 30;
        payload[8..24]
            .copy_from_slice(&"2001:db8::".parse::<std::net::Ipv6Addr>().unwrap().octets());
        let mut link = vec![8, 18, 0, 0, 6, 0, 0, 0];
        link[2..4].copy_from_slice(&7u16.to_ne_bytes());
        payload.extend(link);
        payload.extend([
            16, 0, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255,
        ]);
        payload.extend([16, 2, 0, 0, 192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
        let row = translate(&payload, 7 | (1 << 5), 7, 0, addressFamily::ipv6, None).unwrap();
        assert_eq!(row.destination.prefixLength, 64);
        assert!(row.preferredSource.is_none());
        assert_eq!(row.unhandledAttributes, vec![5]);
        assert!(row.nextHops.is_empty());
    }
    #[test]
    fn radixMaskHeaderDoesNotChangeAddressPrefix() {
        for (family, offset, width) in [(addressFamily::ipv4, 4, 4), (addressFamily::ipv6, 8, 16)] {
            let mut mask = vec![255; offset + width];
            mask[0] = mask.len() as u8;
            assert_eq!(prefix(&mask, family).unwrap(), (width * 8) as u8);
            mask[offset + width - 1] = 0;
            assert_eq!(prefix(&mask, family).unwrap(), ((width - 1) * 8) as u8);
            mask[offset] = 127;
            assert!(prefix(&mask, family).is_err());
            mask[1] = 18;
            assert_eq!(
                prefix(&mask, family).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }
    #[test]
    fn distinctLinkIndicesPreserveRouteInterfaceEvidence() {
        let (mut payload, mask, flags) = fixture(false);
        let mut ifp = [8, 18, 0, 0, 6, 0, 0, 0];
        ifp[2..4].copy_from_slice(&9u16.to_ne_bytes());
        payload.extend(ifp);
        let row = translate(
            &payload,
            mask | (1 << 4),
            8,
            flags,
            addressFamily::ipv4,
            None,
        )
        .unwrap();
        assert_eq!(row.directNextHop.unwrap().interfaceIndex, Some(8));
        assert_eq!(row.unhandledAttributes, [1, 4]);
    }
    #[test]
    fn invalidMasksAndInterfacesFail() {
        let (payload, mask, flags) = fixture(false);
        let row = translate(&payload, mask, 8, flags, addressFamily::ipv4, None).unwrap();
        assert_eq!(row.directNextHop.unwrap().interfaceIndex, Some(8));
        assert_eq!(row.unhandledAttributes, [1]);
        assert!(translate(&payload, mask, 7, flags, addressFamily::ipv6, None).is_err());
        let (payload, mask, _) = fixture(true);
        assert!(translate(&payload, mask, 7, 0, addressFamily::ipv4, None).is_err());
    }
}
