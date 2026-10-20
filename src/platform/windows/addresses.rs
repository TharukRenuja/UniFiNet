//! Native unicast adapter addresses with explicit IPv6 scope and family indices.
#![allow(non_snake_case)]
use super::adapters::{getAdapters, readAdapterId, readNative, readWideString};
use crate::system::interfaces::{scopedInterfaceAddress, scopedInterfaceSnapshot};
use std::{
    collections::HashSet,
    io,
    mem::{MaybeUninit, size_of},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_ALL_INTERFACES, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH, IP_ADAPTER_UNICAST_ADDRESS_LH,
    },
    Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6},
};
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn decodeAdapters(
    buffer: &[MaybeUninit<u64>],
    limit: usize,
) -> io::Result<scopedInterfaceSnapshot> {
    let mut result = scopedInterfaceSnapshot {
        provider: "windowsAdaptersUnicast",
        records: vec![],
        truncated: false,
    };
    let mut pointer = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    let mut visited = HashSet::new();
    let mut addresses = HashSet::new();
    while !pointer.is_null() {
        if visited.len() >= 16384 || !visited.insert(pointer as usize) {
            return Err(invalid("Native adapter cycle or traversal limit"));
        }
        let adapter = unsafe { readNative(buffer, pointer)? };
        let header = unsafe { adapter.Anonymous1.Anonymous };
        if (header.Length as usize) < size_of::<IP_ADAPTER_ADDRESSES_LH>() {
            return Err(invalid("Unsupported native adapter record version"));
        }
        let friendly = readWideString(buffer, adapter.FriendlyName)?;
        let name = if friendly.is_empty() {
            readAdapterId(buffer, adapter.AdapterName)?
        } else {
            friendly
        };
        let mut next = adapter.FirstUnicastAddress;
        while !next.is_null() {
            if addresses.len() >= 65536 || !addresses.insert(next as usize) {
                return Err(invalid("Native unicast cycle or traversal limit"));
            }
            let row: IP_ADAPTER_UNICAST_ADDRESS_LH = unsafe { readNative(buffer, next)? };
            if (unsafe { row.Anonymous.Anonymous.Length } as usize)
                < size_of::<IP_ADAPTER_UNICAST_ADDRESS_LH>()
            {
                return Err(invalid("Unsupported native unicast record version"));
            }
            if row.Address.iSockaddrLength < size_of::<SOCKADDR>() as i32 {
                return Err(invalid("Short native unicast address"));
            }
            let socket = unsafe { readNative(buffer, row.Address.lpSockaddr)? };
            let (address, scopeId, index) = match socket.sa_family {
                AF_INET => {
                    if row.Address.iSockaddrLength < size_of::<SOCKADDR_IN>() as i32 {
                        return Err(invalid("Short native IPv4 unicast address"));
                    }
                    let value: SOCKADDR_IN =
                        unsafe { readNative(buffer, row.Address.lpSockaddr.cast())? };
                    (
                        IpAddr::V4(Ipv4Addr::from(
                            unsafe { value.sin_addr.S_un.S_addr }.to_ne_bytes(),
                        )),
                        None,
                        header.IfIndex,
                    )
                }
                AF_INET6 => {
                    if row.Address.iSockaddrLength < size_of::<SOCKADDR_IN6>() as i32 {
                        return Err(invalid("Short native IPv6 unicast address"));
                    }
                    let value: SOCKADDR_IN6 =
                        unsafe { readNative(buffer, row.Address.lpSockaddr.cast())? };
                    (
                        IpAddr::V6(Ipv6Addr::from(unsafe { value.sin6_addr.u.Byte })),
                        Some(unsafe { value.Anonymous.sin6_scope_id }),
                        adapter.Ipv6IfIndex,
                    )
                }
                _ => return Err(invalid("Unexpected native unicast address family")),
            };
            if result.records.len() == limit {
                result.truncated = true;
                return Ok(result);
            }
            result.records.push(scopedInterfaceAddress {
                name: name.clone(),
                index: (index != 0).then_some(index),
                address,
                scopeId,
            });
            next = row.Next;
        }
        pointer = adapter.Next;
    }
    Ok(result)
}
pub(crate) fn listAddresses(limit: usize) -> io::Result<scopedInterfaceSnapshot> {
    let flags = GAA_FLAG_INCLUDE_ALL_INTERFACES
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_DNS_SERVER;
    match getAdapters(flags)? {
        Some(buffer) => decodeAdapters(&buffer, limit),
        None => Ok(scopedInterfaceSnapshot {
            provider: "windowsAdaptersUnicast",
            records: vec![],
            truncated: false,
        }),
    }
}

#[cfg(test)]
mod checks {
    use super::*;
    fn fixture(ipv6: bool, scope: u32) -> Vec<MaybeUninit<u64>> {
        let mut buffer = vec![MaybeUninit::<u64>::zeroed(); 256];
        let base = buffer.as_mut_ptr().cast::<u8>();
        let mut adapter = IP_ADAPTER_ADDRESSES_LH::default();
        adapter.Anonymous1.Anonymous.Length = size_of::<IP_ADAPTER_ADDRESSES_LH>() as u32;
        adapter.Anonymous1.Anonymous.IfIndex = 7;
        adapter.Ipv6IfIndex = 9;
        adapter.FriendlyName = base.wrapping_add(1024).cast();
        adapter.AdapterName = base.wrapping_add(1200);
        adapter.FirstUnicastAddress = base.wrapping_add(512).cast();
        let mut row = IP_ADAPTER_UNICAST_ADDRESS_LH::default();
        row.Anonymous.Anonymous.Length = size_of::<IP_ADAPTER_UNICAST_ADDRESS_LH>() as u32;
        row.Address.lpSockaddr = base.wrapping_add(768).cast();
        unsafe {
            if ipv6 {
                let mut address = SOCKADDR_IN6::default();
                address.sin6_family = AF_INET6;
                address.sin6_addr.u.Byte = "fe80::1234".parse::<Ipv6Addr>().unwrap().octets();
                address.Anonymous.sin6_scope_id = scope;
                row.Address.iSockaddrLength = size_of::<SOCKADDR_IN6>() as i32;
                base.wrapping_add(768)
                    .cast::<SOCKADDR_IN6>()
                    .write_unaligned(address);
            } else {
                let mut address = SOCKADDR_IN::default();
                address.sin_family = AF_INET;
                address.sin_addr.S_un.S_addr = u32::from_ne_bytes([192, 0, 2, 1]);
                row.Address.iSockaddrLength = size_of::<SOCKADDR_IN>() as i32;
                base.wrapping_add(768)
                    .cast::<SOCKADDR_IN>()
                    .write_unaligned(address);
            }
            base.cast::<IP_ADAPTER_ADDRESSES_LH>()
                .write_unaligned(adapter);
            base.wrapping_add(512)
                .cast::<IP_ADAPTER_UNICAST_ADDRESS_LH>()
                .write_unaligned(row);
            for (index, unit) in "Interface".encode_utf16().chain([0]).enumerate() {
                base.wrapping_add(1024)
                    .cast::<u16>()
                    .add(index)
                    .write_unaligned(unit);
            }
            for (index, byte) in b"adapter-id\0".iter().enumerate() {
                base.wrapping_add(1200 + index).write(*byte);
            }
        }
        buffer
    }
    #[test]
    fn scopeDoesNotBecomeAdapterIndex() {
        for ipv6 in [false, true] {
            for scope in [0, 42, u32::MAX] {
                let result = decodeAdapters(&fixture(ipv6, scope), 1).unwrap();
                let row = &result.records[0];
                assert_eq!(row.name, "Interface");
                assert_eq!(row.index, Some(if ipv6 { 9 } else { 7 }));
                assert_eq!(row.scopeId, if ipv6 { Some(scope) } else { None });
                assert_eq!(
                    row.address,
                    if ipv6 {
                        "fe80::1234".parse::<IpAddr>().unwrap()
                    } else {
                        "192.0.2.1".parse().unwrap()
                    }
                );
                assert!(!result.truncated);
            }
        }
    }
    #[test]
    fn malformedNativeRecordsAndCyclesFail() {
        let mut buffer = fixture(true, 42);
        let base = buffer.as_mut_ptr().cast::<u8>();
        let pointer = base
            .wrapping_add(512)
            .cast::<IP_ADAPTER_UNICAST_ADDRESS_LH>();
        unsafe {
            (*pointer).Address.iSockaddrLength = 1;
        }
        assert!(decodeAdapters(&buffer, 1).is_err());
        unsafe {
            (*pointer).Address.iSockaddrLength = size_of::<SOCKADDR_IN6>() as i32;
            (*pointer).Next = pointer;
        }
        assert!(decodeAdapters(&buffer, 2).is_err());
        unsafe {
            (*pointer).Next = std::ptr::null_mut();
            (*pointer).Address.lpSockaddr = std::ptr::dangling_mut();
        }
        assert!(decodeAdapters(&buffer, 1).is_err());
        unsafe {
            (*pointer).Address.lpSockaddr = base.wrapping_add(768).cast();
            (*pointer).Anonymous.Anonymous.Length = 0;
        }
        assert!(decodeAdapters(&buffer, 1).is_err());
    }
    #[test]
    fn nativeOutputLimitIsExplicit() {
        let mut buffer = fixture(false, 0);
        let base = buffer.as_mut_ptr().cast::<u8>();
        let first = base
            .wrapping_add(512)
            .cast::<IP_ADAPTER_UNICAST_ADDRESS_LH>();
        let second = base
            .wrapping_add(640)
            .cast::<IP_ADAPTER_UNICAST_ADDRESS_LH>();
        unsafe {
            second.write_unaligned(first.read_unaligned());
            (*first).Next = second;
        }
        let result = decodeAdapters(&buffer, 1).unwrap();
        assert_eq!(result.records.len(), 1);
        assert!(result.truncated);
        assert_eq!(decodeAdapters(&buffer, 2).unwrap().records.len(), 2);
    }
}
