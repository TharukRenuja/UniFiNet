//! Guarded runtime alias creation. Native ioctls can update a concurrently added alias.
#![allow(non_snake_case)]
use std::{io, net::IpAddr};
fn request(name: &str, address: IpAddr, prefix: u8, index: u32) -> io::Result<Vec<u8>> {
    if name.is_empty()
        || name.len() >= 16
        || name.as_bytes().contains(&0)
        || index == 0
        || prefix > if address.is_ipv4() { 32 } else { 128 }
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid native address request",
        ));
    }
    if matches!(address,IpAddr::V6(value) if value.is_unicast_link_local() && (value.octets()[2..4] != [0,0] || index > u16::MAX as u32))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Ambiguous native link-local scope",
        ));
    }
    let mut bytes = vec![0; if address.is_ipv4() { 64 } else { 128 }];
    bytes[..name.len()].copy_from_slice(name.as_bytes());
    let (offset, width) = match address {
        IpAddr::V4(value) => {
            bytes[16] = 16;
            bytes[17] = 2;
            bytes[20..24].copy_from_slice(&value.octets());
            (48, 4)
        }
        IpAddr::V6(value) => {
            bytes[16] = 28;
            bytes[17] = 30;
            bytes[24..40].copy_from_slice(&value.octets());
            if value.is_unicast_link_local() {
                bytes[40..44].copy_from_slice(&index.to_ne_bytes());
            }
            bytes[120..124].copy_from_slice(&u32::MAX.to_ne_bytes());
            bytes[124..128].copy_from_slice(&u32::MAX.to_ne_bytes());
            (72, 16)
        }
    };
    bytes[offset] = if width == 4 { 16 } else { 28 };
    let start = offset + if width == 4 { 4 } else { 8 };
    for bit in 0..usize::from(prefix) {
        bytes[start + bit / 8] |= 1 << (7 - bit % 8);
    }
    Ok(bytes)
}
#[cfg(target_os = "macos")]
pub(crate) fn addAddress(
    deadline: std::time::Instant,
    name: &str,
    address: IpAddr,
    prefix: u8,
) -> io::Result<()> {
    use crate::{control::finishChange, system::timeout::remaining};
    use std::{
        ffi::CString,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
    };
    const _: () = assert!(
        std::mem::size_of::<libc::sockaddr_in6>() == 28 && std::mem::size_of::<libc::time_t>() == 8
    );
    let mut attempted = false;
    let mut acknowledged = false;
    let result = (|| {
        remaining(deadline)?;
        let nameBytes = CString::new(name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Invalid interface name"))?;
        let index = unsafe { libc::if_nametoindex(nameBytes.as_ptr()) };
        if index == 0 {
            return Err(io::Error::last_os_error());
        }
        let snapshot = super::addresses::listAddresses(16384)?;
        if snapshot.truncated {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Incomplete native address preflight",
            ));
        }
        if snapshot
            .records
            .iter()
            .any(|row| row.name == name && row.address == address)
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Native address already exists",
            ));
        }
        drop(snapshot);
        let mut bytes = request(name, address, prefix, index)?;
        let family = if address.is_ipv4() {
            libc::AF_INET
        } else {
            libc::AF_INET6
        };
        let raw = unsafe { libc::socket(family, libc::SOCK_DGRAM, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = unsafe { OwnedFd::from_raw_fd(raw) };
        if unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        remaining(deadline)?;
        if unsafe { libc::if_nametoindex(nameBytes.as_ptr()) } != index {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Native interface changed during preflight",
            ));
        }
        // Darwin _IOW: input bit + request size + group i + operation 26.
        let operation = 0x80000000u64 | ((bytes.len() as u64) << 16) | (u64::from(b'i') << 8) | 26;
        attempted = true;
        if unsafe {
            libc::ioctl(
                socket.as_raw_fd(),
                operation as libc::c_ulong,
                bytes.as_mut_ptr(),
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        acknowledged = true;
        Ok(())
    })();
    finishChange(deadline, result, attempted, acknowledged)
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn masksHostAddressesAndNativeLifetimes() {
        for (text, max, maskStart, size) in
            [("192.0.2.17", 32, 52, 64), ("2001:db8::17", 128, 80, 128)]
        {
            for prefix in 0..=max {
                let address: IpAddr = text.parse().unwrap();
                let row = request("test0", address, prefix, 19).unwrap();
                assert_eq!(row.len(), size);
                assert_eq!(&row[..6], b"test0\0");
                for bit in 0..usize::from(max) {
                    assert_eq!(
                        row[maskStart + bit / 8] & (1 << (7 - bit % 8)) != 0,
                        bit < usize::from(prefix)
                    );
                }
                match address {
                    IpAddr::V4(value) => assert_eq!(&row[20..24], &value.octets()),
                    IpAddr::V6(value) => {
                        assert_eq!(&row[24..40], &value.octets());
                        assert_eq!(&row[104..120], &[0; 16]);
                        assert_eq!(&row[120..128], &[255; 8]);
                    }
                }
            }
        }
        let row = request("test0", "fe80::17".parse().unwrap(), 64, 19).unwrap();
        assert_eq!(&row[40..44], &19u32.to_ne_bytes());
        assert!(request("test0", "fe80:1::17".parse().unwrap(), 64, 19).is_err());
        assert!(request("test0", "fe80::17".parse().unwrap(), 64, 65536).is_err());
        assert!(request("bad\0name", "192.0.2.17".parse().unwrap(), 24, 19).is_err());
    }
}
