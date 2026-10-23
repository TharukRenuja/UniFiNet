#![allow(non_camel_case_types, non_snake_case)]
use super::tunnelModel;
use crate::control::tunnels::{packetLayer, tunnelPacket};
use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};
pub(crate) struct device {
    fd: OwnedFd,
}
pub(crate) fn create(name: &str, layer: packetLayer) -> io::Result<device> {
    if layer != packetLayer::ip {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "utun does not provide Ethernet frames",
        ));
    }
    let unit = tunnelModel::unit(name)?;
    let raw = unsafe { libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // Darwin lacks atomic socket CLOEXEC: callers must synchronize creation with exec.
    for (command, value) in [
        (libc::F_SETFD, libc::FD_CLOEXEC),
        (libc::F_SETFL, libc::O_NONBLOCK),
    ] {
        if unsafe { libc::fcntl(fd.as_raw_fd(), command, value) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let enabled: libc::c_int = 1;
    if unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NOSIGPIPE,
            (&enabled as *const libc::c_int).cast(),
            std::mem::size_of_val(&enabled) as libc::socklen_t,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut info: libc::ctl_info = unsafe { std::mem::zeroed() };
    for (out, input) in info.ctl_name.iter_mut().zip(b"com.apple.net.utun_control") {
        *out = *input as libc::c_char;
    }
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::CTLIOCGINFO, &mut info) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let address = libc::sockaddr_ctl {
        sc_len: std::mem::size_of::<libc::sockaddr_ctl>() as u8,
        sc_family: libc::AF_SYSTEM as u8,
        ss_sysaddr: libc::AF_SYS_CONTROL as u16,
        sc_id: info.ctl_id,
        sc_unit: unit,
        sc_reserved: [0; 5],
    };
    if unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&address as *const libc::sockaddr_ctl).cast(),
            std::mem::size_of_val(&address) as libc::socklen_t,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut actual = [0u8; libc::IFNAMSIZ];
    let mut length = actual.len() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SYSPROTO_CONTROL,
            libc::UTUN_OPT_IFNAME,
            actual.as_mut_ptr().cast(),
            &mut length,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    if length as usize > actual.len()
        || length == 0
        || actual[length as usize - 1] != 0
        || &actual[..length as usize - 1] != name.as_bytes()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Unexpected created utun name",
        ));
    }
    Ok(device { fd })
}
impl device {
    pub(crate) fn waitReadable(&mut self, millis: u32) -> io::Result<bool> {
        use std::os::fd::AsFd;
        super::super::packetWait::waitReadable(self.fd.as_fd(), millis)
    }

    pub(crate) fn receive(&mut self, maxBytes: usize) -> io::Result<tunnelPacket> {
        let mut bytes = vec![0; maxBytes + 4];
        let mut vector = libc::iovec {
            iov_base: bytes.as_mut_ptr().cast(),
            iov_len: bytes.len(),
        };
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = &mut vector;
        message.msg_iovlen = 1;
        let count = unsafe { libc::recvmsg(self.fd.as_raw_fd(), &mut message, libc::MSG_DONTWAIT) };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        tunnelModel::decode(
            bytes,
            count as usize,
            message.msg_flags & libc::MSG_TRUNC != 0,
        )
    }
    pub(crate) fn send(&mut self, protocol: u16, bytes: &[u8]) -> io::Result<()> {
        let mut frame = tunnelModel::family(protocol)?.to_be_bytes().to_vec();
        frame.extend_from_slice(bytes);
        let count = unsafe {
            libc::send(
                self.fd.as_raw_fd(),
                frame.as_ptr().cast(),
                frame.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        if count as usize != frame.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "Partial utun injection; do not retry suffix",
            ));
        }
        Ok(())
    }
}
