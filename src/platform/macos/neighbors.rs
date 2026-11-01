//! Passive NET_RT_FLAGS/RTF_LLINFO cache entries, not neighbor discovery or reachability probes.
#![allow(non_snake_case)]
use crate::{
    platform::macosScope::ipv6Address,
    system::{
        addressFamily,
        neighbors::{neighborRecord, neighborState},
    },
};
#[cfg(test)]
use std::net::Ipv6Addr;
use std::{
    io,
    net::{IpAddr, Ipv4Addr},
};
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn translate(
    payload: &[u8],
    mask: u32,
    index: u32,
    flags: u32,
    family: addressFamily,
    embeddedScope: Option<bool>,
) -> io::Result<Option<neighborRecord>> {
    let fields = crate::platform::macosRouting::addresses(payload, mask)?;
    let (destination, gateway) = (fields[0], fields[1]);
    if flags & 0x400 == 0 {
        return Ok(None);
    }
    let destination = destination.ok_or_else(|| invalid("Neighbor destination missing"))?;
    let gateway = gateway.ok_or_else(|| invalid("Neighbor link address missing"))?;
    if gateway.len() < 2 {
        return Err(invalid("Invalid neighbor gateway sockaddr"));
    }
    if gateway[1] != 18 {
        return Ok(None);
    } // AF_LINK; IP gateways are routes, not link neighbors.
    if gateway.len() < 8 {
        return Err(invalid("Truncated native link sockaddr"));
    }
    let linkIndex = u16::from_ne_bytes([gateway[2], gateway[3]]) as u32;
    let interfaceIndex = if linkIndex != 0 { linkIndex } else { index };
    if interfaceIndex == 0 {
        return Err(invalid("Zero native neighbor interface"));
    }
    let nameSize = gateway[5] as usize;
    let linkSize = gateway[6] as usize;
    let selectorSize = gateway[7] as usize;
    let start = 8 + nameSize;
    if start + linkSize + selectorSize > gateway.len() {
        return Err(invalid("Native link address exceeds sockaddr"));
    }
    let linkAddress = (linkSize != 0).then(|| gateway[start..start + linkSize].to_vec());
    let (address, scopeId) = match family {
        addressFamily::ipv4 => {
            if destination.len() < 8 || destination[1] != 2 {
                return Err(invalid("Native IPv4 neighbor address mismatch"));
            }
            (
                IpAddr::V4(Ipv4Addr::new(
                    destination[4],
                    destination[5],
                    destination[6],
                    destination[7],
                )),
                None,
            )
        }
        addressFamily::ipv6 => {
            if destination.len() < 28 || destination[1] != 30 {
                return Err(invalid("Native IPv6 neighbor address mismatch"));
            }
            let (address, scope) = ipv6Address(
                destination[8..24].try_into().unwrap(),
                u32::from_ne_bytes(destination[24..28].try_into().unwrap()),
                embeddedScope,
            )?;
            (IpAddr::V6(address), scope)
        }
    };
    Ok(Some(neighborRecord {
        interfaceIndex,
        nativeRouteInterfaceIndex: Some(index),
        address,
        scopeId,
        linkAddress,
        state: neighborState::unknown,
        nativeState: None,
        nativeFlags: flags,
        isRouter: None,
        cacheAges: None,
    }))
}
#[cfg(target_os = "macos")]
pub(crate) fn listNeighbors(
    family: addressFamily,
    deadline: std::time::Instant,
    limit: usize,
) -> io::Result<crate::system::neighbors::neighborSnapshot> {
    use crate::{
        platform::{
            macosRouting::{messageHeader, readRouting},
            macosScope::scopeMode,
        },
        system::{neighbors::neighborSnapshot, timeout::remaining},
    };
    let scope = if family == addressFamily::ipv6 {
        Some(scopeMode()?)
    } else {
        None
    };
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
            libc::NET_RT_FLAGS,
            libc::RTF_LLINFO,
        ],
        deadline,
    )?;
    if scope.is_some() && Some(scopeMode()?) != scope {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "Native IPv6 scope mode changed during query",
        ));
    }
    let mut offset = 0;
    let mut records = Vec::new();
    let mut truncated = false;
    while offset < bytes.len() {
        remaining(deadline)?;
        let (length, kind) = messageHeader(&bytes[offset..])?;
        if kind != libc::RTM_GET as u8 || length < std::mem::size_of::<libc::rt_msghdr>() {
            return Err(invalid("Unexpected native neighbor routing message"));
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
                return Err(invalid("Invalid native routing error code"));
            }
            return Err(io::Error::from_raw_os_error(header.rtm_errno));
        }
        let payload = &bytes[offset + std::mem::size_of::<libc::rt_msghdr>()..offset + length];
        if let Some(record) = translate(
            payload,
            header.rtm_addrs as u32,
            header.rtm_index as u32,
            header.rtm_flags as u32,
            family,
            scope,
        )? {
            if records.len() == limit {
                truncated = true;
                break;
            }
            records.push(record);
        }
        offset += length;
    }
    remaining(deadline)?;
    Ok(neighborSnapshot {
        provider: "macosRoutingNeighbors",
        family,
        records,
        truncated,
    })
}
#[cfg(test)]
mod checks {
    use super::*;
    fn payload(ipv6: bool) -> Vec<u8> {
        let mut destination = vec![0; if ipv6 { 28 } else { 16 }];
        destination[0] = destination.len() as u8;
        destination[1] = if ipv6 { 30 } else { 2 };
        if ipv6 {
            destination[8..24].copy_from_slice(&"fe80:7::1".parse::<Ipv6Addr>().unwrap().octets());
        } else {
            destination[4..8].copy_from_slice(&[192, 0, 2, 1]);
        }
        let mut link = vec![16, 18, 0, 0, 6, 2, 6, 0, b'e', b'n', 1, 2, 3, 4, 5, 6];
        link[2..4].copy_from_slice(&7u16.to_ne_bytes());
        destination.extend(link);
        destination
    }
    #[test]
    fn cacheEntriesPreserveUnknownStateAndScope() {
        for ipv6 in [false, true] {
            let record = translate(
                &payload(ipv6),
                3,
                7,
                0x400,
                if ipv6 {
                    addressFamily::ipv6
                } else {
                    addressFamily::ipv4
                },
                Some(true),
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                record.address.to_string(),
                if ipv6 { "fe80::1" } else { "192.0.2.1" }
            );
            assert_eq!(record.scopeId, if ipv6 { Some(7) } else { None });
            assert_eq!(record.linkAddress, Some(vec![1, 2, 3, 4, 5, 6]));
            assert_eq!(record.state, neighborState::unknown);
            assert_eq!(record.nativeState, None);
            assert_eq!(record.isRouter, None);
        }
    }
    #[test]
    fn variableLinkLengthsMissingAddressesAndScopeModesAreExplicit() {
        let mut bytes = payload(false);
        bytes[16] = 18;
        bytes[22] = 8;
        bytes.extend([7, 8, 0, 0]);
        let record = translate(&bytes, 3, 7, 0x400, addressFamily::ipv4, None)
            .unwrap()
            .unwrap();
        assert_eq!(record.linkAddress, Some(vec![1, 2, 3, 4, 5, 6, 7, 8]));
        let mut empty = payload(false);
        empty[22] = 0;
        assert!(
            translate(&empty, 3, 7, 0x400, addressFamily::ipv4, None)
                .unwrap()
                .unwrap()
                .linkAddress
                .is_none()
        );
        let bytes = payload(true);
        assert!(translate(&bytes, 3, 7, 0x400, addressFamily::ipv6, None).is_err());
        let plain = translate(&bytes, 3, 7, 0x400, addressFamily::ipv6, Some(false))
            .unwrap()
            .unwrap();
        assert_eq!(plain.address.to_string(), "fe80:7::1");
        assert_eq!(plain.scopeId, None);
        let mut conflict = bytes.clone();
        conflict[24..28].copy_from_slice(&8u32.to_ne_bytes());
        assert!(translate(&conflict, 3, 7, 0x400, addressFamily::ipv6, Some(true)).is_err());
    }
    #[test]
    fn routeAndNeighborInterfacesRemainDistinct() {
        let bytes = payload(false);
        let record = translate(&bytes, 3, 1, 0x400, addressFamily::ipv4, None)
            .unwrap()
            .unwrap();
        assert_eq!(record.interfaceIndex, 7);
        assert_eq!(record.nativeRouteInterfaceIndex, Some(1));
        let mut missingLinkIndex = bytes;
        missingLinkIndex[18..20].copy_from_slice(&0u16.to_ne_bytes());
        let record = translate(&missingLinkIndex, 3, 1, 0x400, addressFamily::ipv4, None)
            .unwrap()
            .unwrap();
        assert_eq!(record.interfaceIndex, 1);
        assert_eq!(record.nativeRouteInterfaceIndex, Some(1));
        assert!(translate(&missingLinkIndex, 3, 0, 0x400, addressFamily::ipv4, None).is_err());
    }

    #[test]
    fn malformedSockaddrsFail() {
        for mode in 0..5 {
            let mut bytes = payload(false);
            match mode {
                0 => bytes[0] = 255,
                1 => bytes[0] = 1,
                2 => bytes[16 + 6] = 250,
                3 => bytes.pop().map(|_| ()).unwrap(),
                _ => bytes.push(0),
            }
            assert!(translate(&bytes, 3, 7, 0x400, addressFamily::ipv4, None).is_err());
        }
        let mut bytes = payload(false);
        bytes[17] = 2;
        assert!(
            translate(&bytes, 3, 7, 0x400, addressFamily::ipv4, None)
                .unwrap()
                .is_none()
        );
    }
}
