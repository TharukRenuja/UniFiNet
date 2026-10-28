//! Kernel multicast invalidations; no requests or polling snapshots.
#![allow(non_snake_case, non_camel_case_types)]
use crate::system::topology::{topologyBatch, topologyChange, topologyChangeKind, topologyDomain};
use std::{
    io, mem,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

pub(crate) struct nativeWatcher {
    socket: OwnedFd,
    initial: bool,
}
impl nativeWatcher {
    pub(crate) fn open() -> io::Result<Self> {
        Self::openGroups(
            (libc::RTMGRP_LINK
                | libc::RTMGRP_IPV4_IFADDR
                | libc::RTMGRP_IPV6_IFADDR
                | libc::RTMGRP_IPV4_ROUTE
                | libc::RTMGRP_IPV6_ROUTE) as u32,
        )
    }
    pub(crate) fn openNextHops() -> io::Result<Self> {
        Self::openGroups(1u32 << (libc::RTNLGRP_NEXTHOP - 1))
    }
    fn openGroups(groups: u32) -> io::Result<Self> {
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut address: libc::sockaddr_nl = unsafe { mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as u16;
        address.nl_groups = groups;
        if unsafe {
            libc::bind(
                socket.as_raw_fd(),
                (&address as *const libc::sockaddr_nl).cast(),
                mem::size_of_val(&address) as libc::socklen_t,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            socket,
            initial: true,
        })
    }
    pub(crate) fn read(&mut self, limit: usize) -> io::Result<topologyBatch> {
        let mut batch = topologyBatch {
            changes: Vec::new(),
            resyncRequired: self.initial,
            budgetExhausted: false,
        };
        self.initial = false;
        let mut buffer = vec![0u8; 65536];
        for _ in 0..32 {
            let mut address: libc::sockaddr_nl = unsafe { mem::zeroed() };
            let mut vector = libc::iovec {
                iov_base: buffer.as_mut_ptr().cast(),
                iov_len: buffer.len(),
            };
            let mut message: libc::msghdr = unsafe { mem::zeroed() };
            message.msg_name = (&mut address as *mut libc::sockaddr_nl).cast();
            message.msg_namelen = mem::size_of_val(&address) as libc::socklen_t;
            message.msg_iov = &mut vector;
            message.msg_iovlen = 1;
            let count =
                unsafe { libc::recvmsg(self.socket.as_raw_fd(), &mut message, libc::MSG_DONTWAIT) };
            if count < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::WouldBlock {
                    return Ok(batch);
                }
                if error.raw_os_error() == Some(libc::ENOBUFS) {
                    batch.resyncRequired = true;
                    continue;
                }
                self.initial = true;
                return Err(error);
            }
            if message.msg_namelen as usize != mem::size_of_val(&address)
                || address.nl_family != libc::AF_NETLINK as u16
                || address.nl_pid != 0
                || message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
            {
                batch.resyncRequired = true;
                continue;
            }
            decode(&buffer[..count as usize], &mut batch, limit);
        }
        batch.budgetExhausted = true;
        Ok(batch)
    }
}
fn decode(data: &[u8], batch: &mut topologyBatch, limit: usize) {
    if data.is_empty() {
        batch.resyncRequired = true;
        return;
    }
    let mut offset = 0;
    while offset < data.len() {
        let frame = &data[offset..];
        if frame.len() < 16 {
            batch.resyncRequired = true;
            return;
        }
        let length = u32::from_ne_bytes(frame[..4].try_into().unwrap()) as usize;
        if length < 16 || length > frame.len() {
            batch.resyncRequired = true;
            return;
        }
        let kind = u16::from_ne_bytes(frame[4..6].try_into().unwrap());
        let flags = u16::from_ne_bytes(frame[6..8].try_into().unwrap());
        if flags & 0x10 != 0 {
            batch.resyncRequired = true;
        }
        let event = match kind {
            16 | 17 => Some((topologyDomain::link, 16)),
            20 | 21 => Some((topologyDomain::address, 8)),
            24 | 25 => Some((topologyDomain::route, 12)),
            104 | 105 | 116 | 117 => Some((topologyDomain::nextHop, 8)),
            1 => None,
            _ => {
                batch.resyncRequired = true;
                None
            }
        };
        if let Some((domain, fixed)) = event {
            if length < 16 + fixed || !validAttributes(&frame[16 + fixed..length]) {
                batch.resyncRequired = true;
            } else if batch.changes.len() == limit {
                batch.resyncRequired = true;
            } else {
                batch.changes.push(topologyChange {
                    domain,
                    kind: if [17, 21, 25, 105, 117].contains(&kind) {
                        topologyChangeKind::removed
                    } else {
                        topologyChangeKind::changed
                    },
                });
            }
        }
        if length == frame.len() {
            return;
        }
        let aligned = (length + 3) & !3;
        if aligned > frame.len() {
            batch.resyncRequired = true;
            return;
        }
        offset += aligned;
    }
}
fn validAttributes(mut bytes: &[u8]) -> bool {
    while !bytes.is_empty() {
        if bytes.len() < 4 {
            return false;
        }
        let length = u16::from_ne_bytes(bytes[..2].try_into().unwrap()) as usize;
        if length < 4 || length > bytes.len() {
            return false;
        }
        if length == bytes.len() {
            return true;
        }
        let aligned = (length + 3) & !3;
        if aligned > bytes.len() {
            return false;
        }
        bytes = &bytes[aligned..];
    }
    true
}
#[cfg(test)]
mod checks {
    use super::*;
    fn batch() -> topologyBatch {
        topologyBatch {
            changes: vec![],
            resyncRequired: false,
            budgetExhausted: false,
        }
    }
    fn frame(kind: u16, size: usize) -> Vec<u8> {
        let mut bytes = vec![0; size];
        bytes[..4].copy_from_slice(&(size as u32).to_ne_bytes());
        bytes[4..6].copy_from_slice(&kind.to_ne_bytes());
        bytes
    }
    #[test]
    fn typedInvalidationsAndBoundedLoss() {
        let mut bytes = frame(16, 32);
        bytes.extend(frame(21, 24));
        bytes.extend(frame(24, 28));
        let mut result = batch();
        decode(&bytes, &mut result, 2);
        assert_eq!(result.changes.len(), 2);
        assert_eq!(result.changes[1].domain, topologyDomain::address);
        assert_eq!(result.changes[1].kind, topologyChangeKind::removed);
        assert!(result.resyncRequired);
    }
    #[test]
    fn malformedOverrunAndUnknownRequireResync() {
        for bytes in [
            vec![],
            vec![0; 15],
            frame(4, 16),
            frame(2, 16),
            frame(99, 16),
            frame(16, 20),
            frame(16, 36),
        ] {
            let mut result = batch();
            decode(&bytes, &mut result, 256);
            assert!(result.resyncRequired);
            assert!(result.changes.is_empty());
        }
        let mut bytes = frame(24, 28);
        bytes[6..8].copy_from_slice(&0x10u16.to_ne_bytes());
        let mut result = batch();
        decode(&bytes, &mut result, 256);
        assert!(result.resyncRequired);
    }
    #[test]
    fn validUnknownAttributesAndPadding() {
        let mut bytes = frame(20, 32);
        bytes[24..26].copy_from_slice(&5u16.to_ne_bytes());
        let mut result = batch();
        decode(&bytes, &mut result, 1);
        assert!(!result.resyncRequired);
        assert_eq!(result.changes.len(), 1);
    }
    #[test]
    fn nextHopObjectsAndBucketsInvalidateWithBoundedLoss() {
        for (kind, removed) in [(104, false), (105, true), (116, false), (117, true)] {
            let bytes = frame(kind, 24);
            let mut result = batch();
            decode(&bytes, &mut result, 1);
            assert!(!result.resyncRequired);
            assert_eq!(result.changes.len(), 1);
            assert_eq!(result.changes[0].domain, topologyDomain::nextHop);
            assert_eq!(
                result.changes[0].kind,
                if removed {
                    topologyChangeKind::removed
                } else {
                    topologyChangeKind::changed
                }
            );
            let mut truncated = batch();
            decode(&bytes[..23], &mut truncated, 1);
            assert!(truncated.resyncRequired);
            assert!(truncated.changes.is_empty());
        }
        let mut bytes = frame(104, 24);
        bytes.extend(frame(105, 24));
        let mut result = batch();
        decode(&bytes, &mut result, 1);
        assert_eq!(result.changes.len(), 1);
        assert!(result.resyncRequired);
    }
    #[test]
    fn descriptorFlagsAreAtomic() {
        let watcher = nativeWatcher::open().unwrap();
        let descriptorFlags = unsafe { libc::fcntl(watcher.socket.as_raw_fd(), libc::F_GETFD) };
        let statusFlags = unsafe { libc::fcntl(watcher.socket.as_raw_fd(), libc::F_GETFL) };
        assert!(descriptorFlags >= 0 && statusFlags >= 0);
        assert_ne!(descriptorFlags & libc::FD_CLOEXEC, 0);
        assert_ne!(statusFlags & libc::O_NONBLOCK, 0);
    }
}

impl std::os::fd::AsFd for nativeWatcher {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        std::os::fd::AsFd::as_fd(&self.socket)
    }
}
