//! macOS routing-socket invalidations; no message filters, requests or polling snapshots.
#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
use crate::platform::macosRouting::{addresses, messageHeader};
use crate::system::topology::{topologyBatch, topologyChange, topologyChangeKind, topologyDomain};

/// Darwin route.h message types. libc models them only on BSD/Apple targets, so the
/// shared decoder aliases them once for both the macOS runtime and non-Mac unit models.
const RTM_ADD: i32 = 0x1;
const RTM_DELETE: i32 = 0x2;
const RTM_CHANGE: i32 = 0x3;
const RTM_RESOLVE: i32 = 0xb;
const RTM_NEWADDR: i32 = 0xc;
const RTM_DELADDR: i32 = 0xd;
const RTM_IFINFO: i32 = 0xe;
const RTM_IFINFO2: i32 = 0x12;

/// Fixed-header payload offsets and addrs-mask offsets, tied to the locked libc
/// Darwin models (and to the rt_msghdr == 92 contract asserted in tests/macos.c,
/// which libc's Rust mirror under-states exactly like routes.rs lookupReply).
const rtHeaderBytes: usize = 92;
const rtAddrsBytes: usize = 12;
const ifaHeaderBytes: usize = 20;
const ifHeaderBytes: usize = 112;
const if2HeaderBytes: usize = 160;
const ifAddrsBytes: usize = 4;
#[cfg(target_os = "macos")]
const _: () = assert!(std::mem::size_of::<libc::ifa_msghdr>() == ifaHeaderBytes);
#[cfg(target_os = "macos")]
const _: () = assert!(std::mem::size_of::<libc::if_msghdr>() == ifHeaderBytes);
#[cfg(target_os = "macos")]
const _: () = assert!(std::mem::size_of::<libc::if_msghdr2>() == if2HeaderBytes);
#[cfg(target_os = "macos")]
const _: () = assert!(std::mem::size_of::<libc::rt_msghdr>() <= rtHeaderBytes);

/// One routing message per datagram; header framing is the only sender check because
/// PF_ROUTE broadcasts carry no nl_pid-equivalent origin field. Unmodeled types,
/// malformed framing or overflowing limits demand fresh snapshots, never guesses.
fn decode(data: &[u8], batch: &mut topologyBatch, limit: usize) {
    let Ok((length, kind)) = messageHeader(data) else {
        batch.resyncRequired = true;
        return;
    };
    if length != data.len() {
        batch.resyncRequired = true;
        return;
    }
    let (domain, kind, headerBytes, addrsBytes) = match i32::from(kind) {
        RTM_ADD => (
            topologyDomain::route,
            topologyChangeKind::changed,
            rtHeaderBytes,
            rtAddrsBytes,
        ),
        RTM_DELETE => (
            topologyDomain::route,
            topologyChangeKind::removed,
            rtHeaderBytes,
            rtAddrsBytes,
        ),
        RTM_CHANGE | RTM_RESOLVE => (
            topologyDomain::route,
            topologyChangeKind::changed,
            rtHeaderBytes,
            rtAddrsBytes,
        ),
        RTM_NEWADDR => (
            topologyDomain::address,
            topologyChangeKind::changed,
            ifaHeaderBytes,
            ifAddrsBytes,
        ),
        RTM_DELADDR => (
            topologyDomain::address,
            topologyChangeKind::removed,
            ifaHeaderBytes,
            ifAddrsBytes,
        ),
        RTM_IFINFO => (
            topologyDomain::link,
            topologyChangeKind::changed,
            ifHeaderBytes,
            ifAddrsBytes,
        ),
        RTM_IFINFO2 => (
            topologyDomain::link,
            topologyChangeKind::changed,
            if2HeaderBytes,
            ifAddrsBytes,
        ),
        _ => {
            // miss/losing/redirect/get/newmaddr/lock/legacy and future types.
            batch.resyncRequired = true;
            return;
        }
    };
    if length < headerBytes {
        batch.resyncRequired = true;
        return;
    }
    let mask = i32::from_ne_bytes(data[addrsBytes..addrsBytes + 4].try_into().unwrap());
    if mask < 0
        || addresses(&data[headerBytes..length], mask as u32).is_err()
        || batch.changes.len() == limit
    {
        batch.resyncRequired = true;
        return;
    }
    batch.changes.push(topologyChange { domain, kind });
}

#[cfg(target_os = "macos")]
mod native {
    use super::*;
    use std::{
        io,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
    };

    /// Retains the creating environment. No worker thread, filter request or
    /// implicit reconfiguration; the host owns snapshot discipline around reads.
    pub(crate) struct nativeWatcher {
        socket: OwnedFd,
        initial: bool,
    }
    impl std::os::fd::AsFd for nativeWatcher {
        fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
            std::os::fd::AsFd::as_fd(&self.socket)
        }
    }
    impl nativeWatcher {
        pub(crate) fn open() -> io::Result<Self> {
            let raw = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            let socket = unsafe { OwnedFd::from_raw_fd(raw) };
            // Darwin socket(2) has no SOCK_CLOEXEC/SOCK_NONBLOCK; the flag setup window
            // against concurrent fork/exec matches routes.rs lookupRoute's documented one.
            if unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0
                || unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                socket,
                initial: true,
            })
        }
        /// Nonblocking read, at most 32 datagrams of 64 KiB and 1..=limit output records.
        /// BSD routing sockets can silently drop queued broadcasts under buffer pressure
        /// with no reader-visible loss signal, so silence never proves unchanged topology.
        pub(crate) fn read(&mut self, limit: usize) -> io::Result<topologyBatch> {
            let mut batch = topologyBatch {
                changes: Vec::new(),
                resyncRequired: self.initial,
                budgetExhausted: false,
            };
            self.initial = false;
            let mut buffer = vec![0u8; 65536];
            for _ in 0..32 {
                let mut vector = libc::iovec {
                    iov_base: buffer.as_mut_ptr().cast(),
                    iov_len: buffer.len(),
                };
                let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
                message.msg_iov = &mut vector;
                message.msg_iovlen = 1;
                let count = unsafe {
                    libc::recvmsg(self.socket.as_raw_fd(), &mut message, libc::MSG_DONTWAIT)
                };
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
                if message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
                    batch.resyncRequired = true;
                    continue;
                }
                decode(&buffer[..count as usize], &mut batch, limit);
            }
            batch.budgetExhausted = true;
            Ok(batch)
        }
    }
}
#[cfg(target_os = "macos")]
pub(crate) use native::nativeWatcher;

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
    fn message(
        kind: i32,
        headerBytes: usize,
        addrsBytes: usize,
        mask: i32,
        payload: &[u8],
    ) -> Vec<u8> {
        let length = headerBytes + payload.len();
        let mut bytes = vec![0u8; length];
        bytes[..2].copy_from_slice(&(length as u16).to_ne_bytes());
        bytes[2] = 5; // RTM_VERSION
        bytes[3] = kind as u8;
        bytes[addrsBytes..addrsBytes + 4].copy_from_slice(&mask.to_ne_bytes());
        bytes[headerBytes..].copy_from_slice(payload);
        bytes
    }
    fn sockaddr(length: usize, family: u8) -> Vec<u8> {
        let mut bytes = vec![0u8; (length + 3) & !3];
        bytes[0] = length as u8;
        bytes[1] = family;
        bytes
    }

    #[test]
    fn typedDomainInvalidations() {
        let payload = sockaddr(16, 2);
        for (kind, header, addrs, mask, domain, expected) in [
            (
                RTM_ADD,
                rtHeaderBytes,
                rtAddrsBytes,
                0x1,
                topologyDomain::route,
                topologyChangeKind::changed,
            ),
            (
                RTM_DELETE,
                rtHeaderBytes,
                rtAddrsBytes,
                0x1,
                topologyDomain::route,
                topologyChangeKind::removed,
            ),
            (
                RTM_CHANGE,
                rtHeaderBytes,
                rtAddrsBytes,
                0x1,
                topologyDomain::route,
                topologyChangeKind::changed,
            ),
            (
                RTM_RESOLVE,
                rtHeaderBytes,
                rtAddrsBytes,
                0x1,
                topologyDomain::route,
                topologyChangeKind::changed,
            ),
            (
                RTM_NEWADDR,
                ifaHeaderBytes,
                ifAddrsBytes,
                0x20,
                topologyDomain::address,
                topologyChangeKind::changed,
            ),
            (
                RTM_DELADDR,
                ifaHeaderBytes,
                ifAddrsBytes,
                0x20,
                topologyDomain::address,
                topologyChangeKind::removed,
            ),
            (
                RTM_IFINFO,
                ifHeaderBytes,
                ifAddrsBytes,
                0,
                topologyDomain::link,
                topologyChangeKind::changed,
            ),
            (
                RTM_IFINFO2,
                if2HeaderBytes,
                ifAddrsBytes,
                0,
                topologyDomain::link,
                topologyChangeKind::changed,
            ),
        ] {
            let mut result = batch();
            // IFINFO/IFINFO2 broadcasts carry no sockaddrs (mask 0, empty payload).
            let body = if mask == 0 {
                &[][..]
            } else {
                payload.as_slice()
            };
            decode(&message(kind, header, addrs, mask, body), &mut result, 256);
            assert!(!result.resyncRequired, "kind {kind:#x}");
            assert_eq!(result.changes.len(), 1);
            assert_eq!(result.changes[0].domain, domain);
            assert_eq!(result.changes[0].kind, expected);
        }
    }

    #[test]
    fn malformedOverrunAndUnknownRequireResync() {
        for bytes in [
            vec![],
            vec![0; 3],
            message(RTM_IFINFO, ifHeaderBytes, ifAddrsBytes, 0, &[])[..20].to_vec(),
            message(0x4, rtHeaderBytes, rtAddrsBytes, 0, &[]), // RTM_GET is unmodeled here
            message(RTM_IFINFO2, if2HeaderBytes, ifAddrsBytes, 0, &[])[..if2HeaderBytes - 1]
                .to_vec(),
            message(0x99, rtHeaderBytes, rtAddrsBytes, 0, &[]),
        ] {
            let mut result = batch();
            decode(&bytes, &mut result, 256);
            assert!(result.resyncRequired, "framing {bytes:?}");
            assert!(result.changes.is_empty());
        }
        // A datagram longer than its declared message length is inconsistent framing.
        let mut bytes = message(RTM_IFINFO, ifHeaderBytes, ifAddrsBytes, 0, &[]);
        bytes.extend([0; 4]);
        let mut result = batch();
        decode(&bytes, &mut result, 256);
        assert!(result.resyncRequired);
        // Negative addrs masks cannot be walked.
        let mut result = batch();
        decode(
            &message(RTM_NEWADDR, ifaHeaderBytes, ifAddrsBytes, -1, &[]),
            &mut result,
            256,
        );
        assert!(result.resyncRequired);
        // A set mask bit whose sockaddr is missing resyncs instead of guessing.
        let mut result = batch();
        decode(
            &message(RTM_DELADDR, ifaHeaderBytes, ifAddrsBytes, 0x40, &[]),
            &mut result,
            256,
        );
        assert!(result.resyncRequired);
    }

    #[test]
    fn limitOverflowAndUnaccountedPayloadResync() {
        let first = message(RTM_ADD, rtHeaderBytes, rtAddrsBytes, 0, &[]);
        let second = message(RTM_DELETE, rtHeaderBytes, rtAddrsBytes, 0, &[]);
        let mut bytes = first.clone();
        bytes.extend_from_slice(&second);
        // Two declared lengths in one datagram are inconsistent per-message framing.
        let mut result = batch();
        decode(&bytes, &mut result, 256);
        assert!(result.resyncRequired);
        assert!(result.changes.is_empty());
        // At the limit a further valid change resyncs and keeps earlier records.
        let mut result = batch();
        result.changes.push(topologyChange {
            domain: topologyDomain::link,
            kind: topologyChangeKind::changed,
        });
        decode(&first, &mut result, 1);
        assert_eq!(result.changes.len(), 1);
        assert!(result.resyncRequired);
        // Unmodeled trailing bytes after an empty mask resync.
        let mut bytes = message(RTM_IFINFO, ifHeaderBytes, ifAddrsBytes, 0, &[0; 4]);
        let length = bytes.len() as u16;
        bytes[..2].copy_from_slice(&length.to_ne_bytes());
        let mut result = batch();
        decode(&bytes, &mut result, 256);
        assert!(result.resyncRequired);
    }
}
