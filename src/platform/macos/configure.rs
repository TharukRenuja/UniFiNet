//! Native runtime link MTU and flag ioctls; no persistent profile edits.
#![allow(non_snake_case)]
use crate::{control::interfaces::finishInterfaceChange, system::timeout::remaining};
use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    time::Instant,
};
const _: () = assert!(libc::IFNAMSIZ == 16 && std::mem::size_of::<libc::ifreq>() == 32);
pub(crate) fn setMtu(deadline: Instant, name: &str, mtu: u32) -> io::Result<()> {
    let mut attempted = false;
    let mut acknowledged = false;
    let result = (|| {
        remaining(deadline)?;
        let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = unsafe { OwnedFd::from_raw_fd(raw) };
        if unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
        for (target, byte) in request.ifr_name.iter_mut().zip(name.bytes()) {
            *target = byte as libc::c_char;
        }
        request.ifr_ifru.ifru_mtu = mtu as i32;
        remaining(deadline)?;
        attempted = true;
        if unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCSIFMTU, &mut request) } < 0 {
            return Err(io::Error::last_os_error());
        }
        acknowledged = true;
        drop(socket);
        remaining(deadline)?;
        Ok(())
    })();
    finishInterfaceChange(deadline, result, attempted, acknowledged)
}

fn adminFlags(flags: i16, enabled: bool) -> i16 {
    if enabled {
        flags | libc::IFF_UP as i16
    } else {
        flags & !(libc::IFF_UP as i16)
    }
}
pub(crate) fn setAdminState(deadline: Instant, name: &str, enabled: bool) -> io::Result<()> {
    let mut attempted = false;
    let mut acknowledged = false;
    let result = (|| {
        remaining(deadline)?;
        let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = unsafe { OwnedFd::from_raw_fd(raw) };
        if unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
        for (slot, byte) in request.ifr_name.iter_mut().zip(name.bytes()) {
            *slot = byte as libc::c_char;
        }
        remaining(deadline)?;
        if unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFFLAGS, &mut request) } < 0 {
            return Err(io::Error::last_os_error());
        }
        request.ifr_ifru.ifru_flags = adminFlags(unsafe { request.ifr_ifru.ifru_flags }, enabled);
        remaining(deadline)?;
        attempted = true;
        if unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCSIFFLAGS, &mut request) } < 0 {
            return Err(io::Error::last_os_error());
        }
        acknowledged = true;
        drop(socket);
        Ok(())
    })();
    finishInterfaceChange(deadline, result, attempted, acknowledged)
}
#[cfg(test)]
mod adminChecks {
    use super::*;
    #[test]
    fn readModifyWritePreservesOtherFlagBits() {
        for bits in [0, 1, 0x7fff, 0x8000, 0xffff] {
            for enabled in [false, true] {
                let before = bits as i16;
                let after = adminFlags(before, enabled);
                assert_eq!(
                    after & !(libc::IFF_UP as i16),
                    before & !(libc::IFF_UP as i16)
                );
                assert_eq!(after & libc::IFF_UP as i16 != 0, enabled);
            }
        }
    }
}
