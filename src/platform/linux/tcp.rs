//! Stable Linux TCP_INFO UAPI prefix, with optional fields gated by returned byte length.
#![allow(non_snake_case)]
use crate::{
    platform::tcp::{counter64, read32},
    system::tcp::{tcpInfoBasis, tcpStreamInfo},
};
use std::{io, net::TcpStream, os::fd::AsRawFd, time::Duration};
pub(super) fn decode(bytes: &[u8]) -> io::Result<tcpStreamInfo> {
    let roundTrip = Duration::from_micros(u64::from(read32(bytes, 68)?));
    Ok(tcpStreamInfo {
        basis: tcpInfoBasis::linuxTcpInfo,
        nativeState: u32::from(bytes[0]),
        roundTrip,
        sentBytes: counter64(bytes, 200),
        receivedBytes: counter64(bytes, 128),
        retransmittedBytes: counter64(bytes, 208),
    })
}
pub(crate) fn read(stream: &TcpStream) -> io::Result<tcpStreamInfo> {
    let mut bytes = [0u8; 512];
    let mut length = bytes.len() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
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
    decode(bytes)
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn oldKernelPrefixDoesNotInventExtendedCounters() {
        let old = decode(&[0; 104]).unwrap();
        assert_eq!(old.sentBytes, None);
        assert_eq!(old.receivedBytes, None);
        let newer = decode(&[0; 216]).unwrap();
        assert_eq!(newer.sentBytes.unwrap().value, 0);
        assert!(decode(&[0; 71]).is_err());
    }
}
