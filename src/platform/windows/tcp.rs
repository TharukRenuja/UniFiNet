//! Socket-local SIO_TCP_INFO v0; no EStats configuration or connection-table lookup.
#![allow(non_snake_case)]
use crate::{
    platform::tcp::{counter64, read32},
    system::tcp::{tcpByteCounter, tcpInfoBasis, tcpStreamInfo},
};
use std::{
    io,
    mem::{offset_of, size_of},
    net::TcpStream,
    os::windows::io::AsRawSocket,
    ptr,
    time::Duration,
};
use windows_sys::Win32::Networking::WinSock::{
    SIO_TCP_INFO, TCP_INFO_v0, WSAGetLastError, WSAIoctl,
};
pub(crate) fn read(stream: &TcpStream) -> io::Result<tcpStreamInfo> {
    // Read bytes so native BOOLEAN never becomes an unchecked Rust bool.
    let mut bytes = [0u8; size_of::<TCP_INFO_v0>()];
    let version = 0u32;
    let mut returned = 0;
    if unsafe {
        WSAIoctl(
            stream.as_raw_socket() as usize,
            SIO_TCP_INFO,
            (&version as *const u32).cast(),
            size_of::<u32>() as u32,
            bytes.as_mut_ptr().cast(),
            bytes.len() as u32,
            &mut returned,
            ptr::null_mut(),
            None,
        )
    } != 0
    {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    if returned as usize != bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Unexpected Windows TCP info v0 length",
        ));
    }
    Ok(tcpStreamInfo {
        basis: tcpInfoBasis::windowsTcpInfoV0,
        nativeState: read32(&bytes, offset_of!(TCP_INFO_v0, State))?,
        roundTrip: Duration::from_micros(u64::from(read32(
            &bytes,
            offset_of!(TCP_INFO_v0, RttUs),
        )?)),
        sentBytes: counter64(&bytes, offset_of!(TCP_INFO_v0, BytesOut)),
        receivedBytes: counter64(&bytes, offset_of!(TCP_INFO_v0, BytesIn)),
        retransmittedBytes: Some(tcpByteCounter {
            value: u64::from(read32(&bytes, offset_of!(TCP_INFO_v0, BytesRetrans))?),
            bitWidth: 32,
        }),
    })
}

pub(crate) fn readPathMtu(
    stream: &impl AsRawSocket,
    peer: std::net::SocketAddr,
) -> io::Result<u32> {
    use windows_sys::Win32::Networking::WinSock::{
        IP_MTU, IPPROTO_IP, IPPROTO_IPV6, IPV6_MTU, getsockopt,
    };
    let (level, option) = if peer.is_ipv4() {
        (IPPROTO_IP, IP_MTU)
    } else {
        (IPPROTO_IPV6, IPV6_MTU)
    };
    let mut mtu = 0u32;
    let mut length = size_of::<u32>() as i32;
    if unsafe {
        getsockopt(
            stream.as_raw_socket() as usize,
            level,
            option,
            (&mut mtu as *mut u32).cast(),
            &mut length,
        )
    } != 0
    {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    if length != size_of::<u32>() as i32 || mtu == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid native path MTU",
        ));
    }
    Ok(mtu)
}
