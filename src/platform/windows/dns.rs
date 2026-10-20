//! Windows adapter DNS view; not global search-order, NRPT or encrypted-DNS policy.
#![allow(non_snake_case)]
use crate::system::dns::{dnsConfiguration, dnsDomain, dnsDomainRole, dnsServer};
use std::{
    collections::HashSet,
    io,
    mem::{MaybeUninit, size_of},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_ALL_INTERFACES, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
        GAA_FLAG_SKIP_UNICAST, IP_ADAPTER_ADDRESSES_LH, IP_ADAPTER_DNS_SERVER_ADDRESS_XP,
    },
    Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6},
};

#[allow(non_upper_case_globals)]
const maxDnsRecords: usize = 16384;
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

use super::adapters::{readAdapterId, readNative, readWideString};
fn decodeAdapters(buffer: &[MaybeUninit<u64>]) -> io::Result<dnsConfiguration> {
    let mut snapshot = dnsConfiguration {
        provider: "windowsAdapters",
        servers: vec![],
        fallbackServers: None,
        domains: vec![],
    };
    let mut pointer = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    let mut adapters = HashSet::new();
    while !pointer.is_null() {
        if adapters.len() >= maxDnsRecords || !adapters.insert(pointer as usize) {
            return Err(invalid("Native DNS adapter cycle or resource limit"));
        }
        let adapter = unsafe { readNative(buffer, pointer)? };
        let header = unsafe { adapter.Anonymous1.Anonymous };
        if (header.Length as usize) < size_of::<IP_ADAPTER_ADDRESSES_LH>() {
            return Err(invalid("Unsupported native adapter record version"));
        }
        let providerScope = readAdapterId(buffer, adapter.AdapterName)?;
        let mut serverPointer = adapter.FirstDnsServerAddress;
        let mut servers = HashSet::new();
        while !serverPointer.is_null() {
            if snapshot.servers.len() >= maxDnsRecords || !servers.insert(serverPointer as usize) {
                return Err(invalid("Native DNS server cycle or resource limit"));
            }
            let server: IP_ADAPTER_DNS_SERVER_ADDRESS_XP =
                unsafe { readNative(buffer, serverPointer)? };
            if (unsafe { server.Anonymous.Anonymous.Length } as usize)
                < size_of::<IP_ADAPTER_DNS_SERVER_ADDRESS_XP>()
            {
                return Err(invalid("Unsupported native DNS server record version"));
            }
            let length = server.Address.iSockaddrLength;
            if length < size_of::<SOCKADDR>() as i32 {
                return Err(invalid("Short native DNS socket address"));
            }
            let address = unsafe { readNative(buffer, server.Address.lpSockaddr)? };
            let (address, port, scopeId, index) = match address.sa_family {
                AF_INET => {
                    if length < size_of::<SOCKADDR_IN>() as i32 {
                        return Err(invalid("Short IPv4 DNS socket address"));
                    }
                    let value: SOCKADDR_IN =
                        unsafe { readNative(buffer, server.Address.lpSockaddr.cast())? };
                    (
                        IpAddr::V4(Ipv4Addr::from(
                            unsafe { value.sin_addr.S_un.S_addr }.to_ne_bytes(),
                        )),
                        u16::from_be(value.sin_port),
                        None,
                        header.IfIndex,
                    )
                }
                AF_INET6 => {
                    if length < size_of::<SOCKADDR_IN6>() as i32 {
                        return Err(invalid("Short IPv6 DNS socket address"));
                    }
                    let value: SOCKADDR_IN6 =
                        unsafe { readNative(buffer, server.Address.lpSockaddr.cast())? };
                    (
                        IpAddr::V6(Ipv6Addr::from(unsafe { value.sin6_addr.u.Byte })),
                        u16::from_be(value.sin6_port),
                        Some(unsafe { value.Anonymous.sin6_scope_id }),
                        adapter.Ipv6IfIndex,
                    )
                }
                _ => return Err(invalid("Unsupported native DNS address family")),
            };
            snapshot.servers.push(dnsServer {
                providerScope: Some(providerScope.clone()),
                interfaceIndex: (index != 0).then_some(index),
                address,
                scopeId,
                port: Some(port),
                tlsServerName: None,
            });
            serverPointer = server.Next;
        }
        let suffix = readWideString(buffer, adapter.DnsSuffix)?;
        if !suffix.is_empty() {
            let index = if header.IfIndex != 0 {
                header.IfIndex
            } else {
                adapter.Ipv6IfIndex
            };
            snapshot.domains.push(dnsDomain {
                providerScope: Some(providerScope.clone()),
                interfaceIndex: (index != 0).then_some(index),
                name: suffix,
                role: dnsDomainRole::adapterSuffix,
                routeOnly: None,
            });
        }
        pointer = adapter.Next;
    }
    Ok(snapshot)
}

pub(crate) fn getDnsConfiguration() -> io::Result<dnsConfiguration> {
    let flags = GAA_FLAG_INCLUDE_ALL_INTERFACES
        | GAA_FLAG_SKIP_UNICAST
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST;
    match super::adapters::getAdapters(flags)? {
        Some(buffer) => decodeAdapters(&buffer),
        None => Ok(dnsConfiguration {
            provider: "windowsAdapters",
            servers: vec![],
            fallbackServers: None,
            domains: vec![],
        }),
    }
}

#[cfg(test)]
mod checks {
    use super::*;
    use std::ptr;
    fn fixture(ipv6: bool) -> Vec<MaybeUninit<u64>> {
        let mut buffer = vec![MaybeUninit::<u64>::zeroed(); 256];
        let base = buffer.as_mut_ptr().cast::<u8>();
        let mut adapter = IP_ADAPTER_ADDRESSES_LH::default();
        adapter.Anonymous1.Anonymous.Length = size_of::<IP_ADAPTER_ADDRESSES_LH>() as u32;
        adapter.Anonymous1.Anonymous.IfIndex = 7;
        adapter.AdapterName = base.wrapping_add(1200);
        adapter.Ipv6IfIndex = 9;
        adapter.FirstDnsServerAddress = base.wrapping_add(512).cast();
        adapter.DnsSuffix = base.wrapping_add(1024).cast();
        let mut server = IP_ADAPTER_DNS_SERVER_ADDRESS_XP::default();
        server.Anonymous.Anonymous.Length = size_of::<IP_ADAPTER_DNS_SERVER_ADDRESS_XP>() as u32;
        server.Address.lpSockaddr = base.wrapping_add(768).cast();
        unsafe {
            base.cast::<IP_ADAPTER_ADDRESSES_LH>()
                .write_unaligned(adapter);
            if ipv6 {
                let mut value = SOCKADDR_IN6::default();
                value.sin6_family = AF_INET6;
                value.sin6_port = 853u16.to_be();
                value.sin6_addr.u.Byte = "fe80::53".parse::<Ipv6Addr>().unwrap().octets();
                value.Anonymous.sin6_scope_id = 42;
                server.Address.iSockaddrLength = size_of::<SOCKADDR_IN6>() as i32;
                base.wrapping_add(768)
                    .cast::<SOCKADDR_IN6>()
                    .write_unaligned(value);
            } else {
                let mut value = SOCKADDR_IN::default();
                value.sin_family = AF_INET;
                value.sin_port = 53u16.to_be();
                value.sin_addr.S_un.S_addr = u32::from_ne_bytes([192, 0, 2, 53]);
                server.Address.iSockaddrLength = size_of::<SOCKADDR_IN>() as i32;
                base.wrapping_add(768)
                    .cast::<SOCKADDR_IN>()
                    .write_unaligned(value);
            }
            base.wrapping_add(512)
                .cast::<IP_ADAPTER_DNS_SERVER_ADDRESS_XP>()
                .write_unaligned(server);
            for (index, byte) in b"adapter-fixture\0".iter().enumerate() {
                base.wrapping_add(1200 + index).write(*byte);
            }
            for (index, unit) in "corp.example".encode_utf16().chain([0]).enumerate() {
                base.wrapping_add(1024)
                    .cast::<u16>()
                    .add(index)
                    .write_unaligned(unit);
            }
        }
        buffer
    }
    #[test]
    fn scopePortAndSuffixArePreserved() {
        for ipv6 in [false, true] {
            let snapshot = decodeAdapters(&fixture(ipv6)).unwrap();
            let server = &snapshot.servers[0];
            assert_eq!(server.interfaceIndex, Some(if ipv6 { 9 } else { 7 }));
            assert_eq!(server.scopeId, if ipv6 { Some(42) } else { None });
            assert_eq!(server.port, Some(if ipv6 { 853 } else { 53 }));
            assert_eq!(
                server.address,
                if ipv6 {
                    "fe80::53".parse::<IpAddr>().unwrap()
                } else {
                    "192.0.2.53".parse().unwrap()
                }
            );
            assert_eq!(snapshot.domains[0].name, "corp.example");
            assert_eq!(server.providerScope.as_deref(), Some("adapter-fixture"));
            assert_eq!(snapshot.domains[0].providerScope, server.providerScope);
            assert_eq!(snapshot.domains[0].routeOnly, None);
            assert_eq!(snapshot.fallbackServers, None);
        }
    }
    #[test]
    fn invalidPointersAndCyclesFail() {
        assert!(decodeAdapters(&[]).is_err());
        let mut buffer = fixture(false);
        let pointer = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        unsafe {
            (*pointer).Next = pointer;
        }
        assert!(decodeAdapters(&buffer).is_err());
        unsafe {
            (*pointer).Next = ptr::null_mut();
            (*pointer).FirstDnsServerAddress = ptr::dangling_mut();
        }
        assert!(decodeAdapters(&buffer).is_err());
        let mut buffer = fixture(false);
        let base = buffer.as_mut_ptr().cast::<u8>();
        unsafe {
            base.wrapping_add(1024).cast::<u16>().write(0xd800);
            base.wrapping_add(1026).cast::<u16>().write(0);
        }
        assert!(decodeAdapters(&buffer).is_err());
    }
}
