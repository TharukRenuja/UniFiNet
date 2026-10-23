#![allow(non_camel_case_types, non_snake_case)]
use crate::control::tunnels::{invalid, packetLayer, tunnelPacket};
use std::{
    fs::OpenOptions,
    io,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::fs::OpenOptionsExt,
    },
};
pub(crate) struct device {
    fd: OwnedFd,
    layer: packetLayer,
}
pub(crate) fn create(name: &str, layer: packetLayer) -> io::Result<device> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open("/dev/net/tun")?;
    let fd: OwnedFd = file.into();
    // Packet information is retained internally so short reads report TUN_PKT_STRIP.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (out, input) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *out = input as libc::c_char;
    }
    request.ifr_ifru.ifru_flags = (libc::IFF_TUN_EXCL
        | match layer {
            packetLayer::ip => libc::IFF_TUN,
            packetLayer::ethernet => libc::IFF_TAP,
        }) as libc::c_short;
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNSETIFF, &mut request) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(device { fd, layer })
}
impl device {
    pub(crate) fn waitReadable(&mut self, millis: u32) -> io::Result<bool> {
        use std::os::fd::AsFd;
        super::super::packetWait::waitReadable(self.fd.as_fd(), millis)
    }

    pub(crate) fn receive(&mut self, maxBytes: usize) -> io::Result<tunnelPacket> {
        let mut bytes = vec![0u8; maxBytes + 4];
        let count =
            unsafe { libc::read(self.fd.as_raw_fd(), bytes.as_mut_ptr().cast(), bytes.len()) };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        decode(bytes, count as usize)
    }
    pub(crate) fn send(&mut self, protocol: u16, bytes: &[u8]) -> io::Result<()> {
        if self.layer == packetLayer::ip && !matches!(protocol, 0x0800 | 0x86dd) {
            return Err(invalid("IP tunnel requires IPv4 or IPv6 protocol"));
        }
        let mut frame = Vec::with_capacity(bytes.len() + 4);
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&protocol.to_be_bytes());
        frame.extend_from_slice(bytes);
        let count = unsafe { libc::write(self.fd.as_raw_fd(), frame.as_ptr().cast(), frame.len()) };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        if count as usize != frame.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "Partial packet injection; do not retry suffix",
            ));
        }
        Ok(())
    }
}
fn decode(mut bytes: Vec<u8>, count: usize) -> io::Result<tunnelPacket> {
    if count < 4 || count > bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid packet header length",
        ));
    }
    let flags = u16::from_ne_bytes([bytes[0], bytes[1]]);
    if flags != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Packet consumed with truncation or unsupported flags",
        ));
    }
    let protocol = u16::from_be_bytes([bytes[2], bytes[3]]);
    bytes.truncate(count);
    bytes.drain(..4);
    Ok(tunnelPacket { protocol, bytes })
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn framingAndTruncation() {
        let p = decode(vec![0, 0, 0x86, 0xdd, 1, 2, 0, 0], 6).unwrap();
        assert_eq!(p.protocol, 0x86dd);
        assert_eq!(p.bytes, [1, 2]);
        let mut frame = vec![0, 0, 8, 0, 1];
        frame[..2].copy_from_slice(&(libc::TUN_PKT_STRIP as u16).to_ne_bytes());
        assert!(decode(frame, 5).is_err());
        assert!(decode(vec![0; 4], 3).is_err());
        assert!(decode(vec![0; 4], 5).is_err());
    }
}
