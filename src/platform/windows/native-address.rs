//! Native sockaddr encoding shared by route and interface address creation.
#![allow(non_snake_case)]
use std::net::IpAddr;
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET};
pub(super) fn address(value: IpAddr, index: u32) -> SOCKADDR_INET {
    let mut result = SOCKADDR_INET::default();
    match value {
        IpAddr::V4(value) => {
            result.Ipv4.sin_family = AF_INET;
            result.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(value.octets());
        }
        IpAddr::V6(value) => {
            result.Ipv6.sin6_family = AF_INET6;
            result.Ipv6.sin6_addr.u.Byte = value.octets();
            if value.is_unicast_link_local() {
                result.Ipv6.Anonymous.sin6_scope_id = index;
            }
        }
    }
    result
}
