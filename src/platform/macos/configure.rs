//! Native runtime link MTU ioctl; no persistent network profile edits.
#![allow(non_snake_case)]
use crate::{control::interfaces::finishMtu, system::timeout::remaining};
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
    finishMtu(deadline, result, attempted, acknowledged)
}
