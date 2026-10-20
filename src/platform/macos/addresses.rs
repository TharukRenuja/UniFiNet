//! Public getifaddrs sockaddr validation and native IPv6 scope normalization.
#![allow(non_snake_case)]
use crate::platform::macosScope::ipv6Address;
use std::{io, net::Ipv6Addr};
fn decodeIpv6(bytes: [u8; 16], scope: u32, mode: bool) -> io::Result<(Ipv6Addr, Option<u32>)> {
    let (address, zone) = ipv6Address(bytes, scope, Some(mode))?;
    Ok((address, Some(zone.unwrap_or(0))))
}
// Pointer must refer to a live native getifaddrs row or a correctly sized native fixture.
#[cfg(target_os = "macos")]
unsafe fn decodeAddress(
    pointer: *const libc::sockaddr,
    mode: bool,
) -> io::Result<Option<(std::net::IpAddr, Option<u32>)>> {
    use std::{
        mem::size_of,
        net::{IpAddr, Ipv4Addr},
    };
    if pointer.is_null() {
        return Ok(None);
    }
    match i32::from(unsafe { (*pointer).sa_family }) {
        libc::AF_INET => {
            if usize::from(unsafe { (*pointer).sa_len }) < size_of::<libc::sockaddr_in>() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Short native IPv4 interface address",
                ));
            }
            let address = unsafe { &*pointer.cast::<libc::sockaddr_in>() };
            Ok(Some((
                IpAddr::V4(Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes())),
                None,
            )))
        }
        libc::AF_INET6 => {
            if usize::from(unsafe { (*pointer).sa_len }) < size_of::<libc::sockaddr_in6>() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Short native IPv6 interface address",
                ));
            }
            let address = unsafe { &*pointer.cast::<libc::sockaddr_in6>() };
            let (address, scope) =
                decodeIpv6(address.sin6_addr.s6_addr, address.sin6_scope_id, mode)?;
            Ok(Some((IpAddr::V6(address), scope)))
        }
        _ => Ok(None),
    }
}
#[cfg(target_os = "macos")]
pub(crate) fn listAddresses(
    limit: usize,
) -> io::Result<crate::system::interfaces::scopedInterfaceSnapshot> {
    use crate::platform::macosScope::scopeMode;
    let before = scopeMode()?;
    let result =
        crate::platform::addresses::collectAddresses("macosGetifaddrs", limit, |pointer| unsafe {
            decodeAddress(pointer, before)
        })?;
    if scopeMode()? != before {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "Native IPv6 scope mode changed during address query",
        ));
    }
    Ok(result)
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn scopedAddressNormalizationPreservesNativeEvidence() {
        let canonical = "fe80::1234".parse::<Ipv6Addr>().unwrap();
        for mode in [false, true] {
            for scope in [0, 7, u32::MAX] {
                assert_eq!(
                    decodeIpv6(canonical.octets(), scope, mode).unwrap(),
                    (canonical, Some(scope))
                );
            }
        }
        let mut embedded = canonical.octets();
        embedded[2..4].copy_from_slice(&7u16.to_be_bytes());
        assert_eq!(decodeIpv6(embedded, 0, true).unwrap(), (canonical, Some(7)));
        assert_eq!(decodeIpv6(embedded, 7, true).unwrap(), (canonical, Some(7)));
        assert_eq!(
            decodeIpv6(embedded, 8, true).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            decodeIpv6(embedded, 0, false).unwrap(),
            (Ipv6Addr::from(embedded), Some(0))
        );
        let global = "2001:db8::1234".parse::<Ipv6Addr>().unwrap();
        assert_eq!(
            decodeIpv6(global.octets(), 0, true).unwrap(),
            (global, Some(0))
        );
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn nativeSockaddrLengthsAreChecked() {
        let mut address: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        address.sin6_family = libc::AF_INET6 as _;
        address.sin6_addr.s6_addr = Ipv6Addr::LOCALHOST.octets();
        assert!(
            unsafe { decodeAddress((&address as *const libc::sockaddr_in6).cast(), false) }
                .is_err()
        );
        address.sin6_len = std::mem::size_of::<libc::sockaddr_in6>() as u8;
        assert_eq!(
            unsafe { decodeAddress((&address as *const libc::sockaddr_in6).cast(), false) }
                .unwrap(),
            Some((std::net::IpAddr::V6(Ipv6Addr::LOCALHOST), Some(0)))
        );
    }
}
