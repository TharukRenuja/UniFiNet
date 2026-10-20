//! Native getifaddrs IPv6 zones; no second address snapshot or inferred scope.
#![allow(non_snake_case, non_camel_case_types)]
use crate::system::interfaces::scopedInterfaceSnapshot;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
// Pointer must come from the live getifaddrs list or a correctly sized native fixture.
unsafe fn decodeAddress(pointer: *const libc::sockaddr) -> Option<(IpAddr, Option<u32>)> {
    if pointer.is_null() {
        return None;
    }
    match i32::from(unsafe { (*pointer).sa_family }) {
        libc::AF_INET => {
            let address = unsafe { &*pointer.cast::<libc::sockaddr_in>() };
            Some((
                IpAddr::V4(Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes())),
                None,
            ))
        }
        libc::AF_INET6 => {
            let address = unsafe { &*pointer.cast::<libc::sockaddr_in6>() };
            Some((
                IpAddr::V6(Ipv6Addr::from(address.sin6_addr.s6_addr)),
                Some(address.sin6_scope_id),
            ))
        }
        _ => None,
    }
}
pub(crate) fn listAddresses(limit: usize) -> io::Result<scopedInterfaceSnapshot> {
    crate::platform::addresses::collectAddresses("linuxGetifaddrs", limit, |pointer| {
        Ok(unsafe { decodeAddress(pointer) })
    })
}

#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn nativeAddressesPreserveScopeWithoutGuessing() {
        let mut address: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        address.sin6_family = libc::AF_INET6 as _;
        address.sin6_addr.s6_addr = "fe80::1234".parse::<Ipv6Addr>().unwrap().octets();
        for scope in [0, 7, u32::MAX] {
            address.sin6_scope_id = scope;
            let result =
                unsafe { decodeAddress((&address as *const libc::sockaddr_in6).cast()) }.unwrap();
            assert_eq!(result, ("fe80::1234".parse().unwrap(), Some(scope)));
        }
        let mut ipv4: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        ipv4.sin_family = libc::AF_INET as _;
        ipv4.sin_addr.s_addr = u32::from_ne_bytes([192, 0, 2, 1]);
        assert_eq!(
            unsafe { decodeAddress((&ipv4 as *const libc::sockaddr_in).cast()) },
            Some(("192.0.2.1".parse().unwrap(), None))
        );
        assert_eq!(unsafe { decodeAddress(std::ptr::null()) }, None);
        let mut other: libc::sockaddr = unsafe { std::mem::zeroed() };
        other.sa_family = libc::AF_UNIX as _;
        assert_eq!(unsafe { decodeAddress(&other) }, None);
    }
}
