//! Shared owned POSIX address-list traversal; OS-specific sockaddr decoding stays in adapters.
#![allow(non_snake_case, non_camel_case_types)]
use crate::system::interfaces::{scopedInterfaceAddress, scopedInterfaceSnapshot};
use std::{ffi::CStr, io, net::IpAddr};
struct addressList(*mut libc::ifaddrs);
impl Drop for addressList {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
}
pub(crate) fn collectAddresses(
    provider: &'static str,
    limit: usize,
    mut decode: impl FnMut(*const libc::sockaddr) -> io::Result<Option<(IpAddr, Option<u32>)>>,
) -> io::Result<scopedInterfaceSnapshot> {
    let mut head = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let list = addressList(head);
    let mut next = list.0;
    let mut records = Vec::new();
    let mut visited = 0;
    let mut truncated = false;
    while !next.is_null() {
        if visited == 65536 {
            truncated = true;
            break;
        }
        visited += 1;
        let row = unsafe { &*next };
        next = row.ifa_next;
        let Some((address, scopeId)) = decode(row.ifa_addr)? else {
            continue;
        };
        if records.len() == limit {
            truncated = true;
            break;
        }
        if row.ifa_name.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Native interface name missing",
            ));
        }
        let name = unsafe { CStr::from_ptr(row.ifa_name) };
        if name.to_bytes().is_empty() || name.to_bytes().len() >= libc::IF_NAMESIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Native interface name has invalid length",
            ));
        }
        let index = unsafe { libc::if_nametoindex(row.ifa_name) };
        records.push(scopedInterfaceAddress {
            name: name.to_string_lossy().into_owned(),
            index: (index != 0).then_some(index),
            address,
            scopeId,
        });
    }
    records.sort_by(|left, right| {
        (&left.name, left.index, left.address, left.scopeId).cmp(&(
            &right.name,
            right.index,
            right.address,
            right.scopeId,
        ))
    });
    Ok(scopedInterfaceSnapshot {
        provider,
        records,
        truncated,
    })
}
