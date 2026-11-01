//! Public tcp_connection_info byte layout; no libc bitfield mirror is instantiated.
#![allow(non_snake_case, non_camel_case_types)]
use crate::{
    platform::tcp::{counter64, read32},
    system::tcp::{tcpInfoBasis, tcpStreamInfo},
};
use std::{io, net::TcpStream, os::fd::AsRawFd, time::Duration};
pub(crate) fn read(stream: &TcpStream) -> io::Result<tcpStreamInfo> {
    let mut bytes = [0u8; 512];
    let mut length = bytes.len() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_CONNECTION_INFO,
            bytes.as_mut_ptr().cast(),
            &mut length,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let bytes = bytes.get(..length as usize).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Native TCP info length exceeds buffer",
        )
    })?;
    let roundTrip = Duration::from_millis(u64::from(read32(bytes, 44)?));
    Ok(tcpStreamInfo {
        basis: tcpInfoBasis::macosTcpConnectionInfo,
        nativeState: u32::from(bytes[0]),
        roundTrip,
        sentBytes: counter64(bytes, 64),
        receivedBytes: counter64(bytes, 88),
        retransmittedBytes: counter64(bytes, 72),
    })
}

pub(crate) fn readPathMtu(stream: &impl AsRawFd, peer: std::net::SocketAddr) -> io::Result<u32> {
    if peer.is_ipv4() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "macOS IPv4 socket path MTU unavailable",
        ));
    }
    // Darwin in6.h: ip6_mtuinfo is sockaddr_in6 followed by a native uint32_t.
    #[repr(C)]
    struct mtuInfo {
        address: libc::sockaddr_in6,
        mtu: u32,
    }
    let mut value: mtuInfo = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<mtuInfo>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_IPV6,
            44,
            (&mut value as *mut mtuInfo).cast(),
            &mut length,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if length as usize != std::mem::size_of::<mtuInfo>() || value.mtu == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid Darwin path MTU result",
        ));
    }
    Ok(value.mtu)
}
