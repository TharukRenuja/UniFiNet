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
    if mask.len() > 1 && ![0, nativeFamily].contains(&mask[1]) {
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
    let mut mergeIndex = |value: u32| -> io::Result<()> {
        if value == 0 {
            return Ok(());
        }
        if interfaceIndex.is_some_and(|index| index != value) {
            return Err(invalid("Conflicting route interface indices"));
        }
        interfaceIndex = Some(value);
        Ok(())
    };
    if let Some(ifp) = fields[4] {
        mergeIndex(linkIndex(ifp)?)?;
    }
    let gateway = if let Some(value) = fields[1] {
        if value.get(1) == Some(&18) {
            mergeIndex(linkIndex(value)?)?;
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
#[cfg(test)]
mod checks {
    use super::*;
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
    fn invalidMasksAndInterfacesFail() {
        let (payload, mask, flags) = fixture(false);
        assert!(translate(&payload, mask, 8, flags, addressFamily::ipv4, None).is_err());
        assert!(translate(&payload, mask, 7, flags, addressFamily::ipv6, None).is_err());
        let (payload, mask, _) = fixture(true);
        assert!(translate(&payload, mask, 7, 0, addressFamily::ipv4, None).is_err());
    }
}
