//! Public NET_RT_IFLIST2 interface data, with checked native message framing.
#![allow(non_snake_case)]
use std::io;
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn messageHeader(bytes: &[u8]) -> io::Result<(usize, u8)> {
    if bytes.len() < 4 {
        return Err(invalid("Truncated native routing header"));
    }
    let length = usize::from(u16::from_ne_bytes([bytes[0], bytes[1]]));
    if bytes[2] != 5 || length < 4 || length > bytes.len() {
        return Err(invalid("Invalid native routing message"));
    }
    Ok((length, bytes[3]))
}
#[cfg(target_os = "macos")]
mod native {
    use super::*;
    use crate::system::{counters::interfaceCounters, timeout::remaining};
    use std::time::Instant;
    fn decode(
        bytes: &[u8],
        deadline: Instant,
        limit: usize,
    ) -> io::Result<(Vec<interfaceCounters>, bool)> {
        let mut offset = 0;
        let mut records = Vec::new();
        while offset < bytes.len() {
            remaining(deadline)?;
            let (length, kind) = messageHeader(&bytes[offset..])?;
            if i32::from(kind) == libc::RTM_IFINFO2 {
                if length < std::mem::size_of::<libc::if_msghdr2>() {
                    return Err(invalid("Truncated native interface data"));
                }
                if records.len() == limit {
                    return Ok((records, true));
                }
                let row = unsafe {
                    bytes
                        .as_ptr()
                        .add(offset)
                        .cast::<libc::if_msghdr2>()
                        .read_unaligned()
                };
                if row.ifm_index == 0 {
                    return Err(invalid("Zero native interface index"));
                }
                records.push(interfaceCounters {
                    interfaceIndex: u32::from(row.ifm_index),
                    nativeInterfaceId: None,
                    receivedBytes: Some(row.ifm_data.ifi_ibytes),
                    sentBytes: Some(row.ifm_data.ifi_obytes),
                    receivedErrors: Some(row.ifm_data.ifi_ierrors),
                    sentErrors: Some(row.ifm_data.ifi_oerrors),
                    receivedDrops: Some(row.ifm_data.ifi_iqdrops),
                    sentDrops: None,
                    counterBits: Some(64),
                    measurementBasis: "macosIfData64",
                });
            }
            offset += length;
        }
        Ok((records, false))
    }
    pub(crate) fn listInterfaceCounters(
        deadline: Instant,
        limit: usize,
    ) -> io::Result<(&'static str, Vec<interfaceCounters>, bool)> {
        let mut mib = [libc::CTL_NET, libc::PF_ROUTE, 0, 0, libc::NET_RT_IFLIST2, 0];
        for _ in 0..3 {
            remaining(deadline)?;
            let mut length = 0;
            if unsafe {
                libc::sysctl(
                    mib.as_mut_ptr(),
                    6,
                    std::ptr::null_mut(),
                    &mut length,
                    std::ptr::null_mut(),
                    0,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            remaining(deadline)?;
            if length > 16 * 1024 * 1024 {
                return Err(invalid("Native interface buffer exceeds resource bound"));
            }
            if length == 0 {
                return Ok(("macosRoutingCounters", Vec::new(), false));
            }
            let mut bytes = vec![0u8; length];
            if unsafe {
                libc::sysctl(
                    mib.as_mut_ptr(),
                    6,
                    bytes.as_mut_ptr().cast(),
                    &mut length,
                    std::ptr::null_mut(),
                    0,
                )
            } != 0
            {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::ENOMEM) {
                    continue;
                }
                return Err(error);
            }
            remaining(deadline)?;
            if length > bytes.len() {
                return Err(invalid("Native interface buffer size mismatch"));
            }
            let (records, truncated) = decode(&bytes[..length], deadline, limit)?;
            return Ok(("macosRoutingCounters", records, truncated));
        }
        Err(io::Error::from_raw_os_error(libc::ENOMEM))
    }
    #[cfg(test)]
    mod checks {
        use super::*;
        #[test]
        fn nativeInterfaceLayoutAndWidth() {
            let length = std::mem::size_of::<libc::if_msghdr2>();
            let mut bytes = vec![0u8; length];
            bytes[..2].copy_from_slice(&(length as u16).to_ne_bytes());
            bytes[2] = libc::RTM_VERSION as u8;
            bytes[3] = libc::RTM_IFINFO2 as u8;
            let index = std::mem::offset_of!(libc::if_msghdr2, ifm_index);
            bytes[index..index + 2].copy_from_slice(&7u16.to_ne_bytes());
            let counter = std::mem::offset_of!(libc::if_msghdr2, ifm_data)
                + std::mem::offset_of!(libc::if_data64, ifi_ibytes);
            bytes[counter..counter + 8].copy_from_slice(&u64::MAX.to_ne_bytes());
            let (records, truncated) = decode(
                &bytes,
                Instant::now() + std::time::Duration::from_secs(1),
                1,
            )
            .unwrap();
            assert!(!truncated);
            assert_eq!(records[0].receivedBytes, Some(u64::MAX));
            assert_eq!(records[0].sentDrops, None);
        }
    }
}
#[cfg(target_os = "macos")]
pub(crate) use native::listInterfaceCounters;
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn routingFrameLengthsAndVersions() {
        let mut bytes = vec![0; 8];
        bytes[..2].copy_from_slice(&8u16.to_ne_bytes());
        bytes[2] = 5;
        bytes[3] = 18;
        assert_eq!(messageHeader(&bytes).unwrap(), (8, 18));
        for length in [0u16, 3, 9] {
            bytes[..2].copy_from_slice(&length.to_ne_bytes());
            assert!(messageHeader(&bytes).is_err())
        }
        bytes[..2].copy_from_slice(&8u16.to_ne_bytes());
        bytes[2] = 6;
        assert!(messageHeader(&bytes).is_err());
        assert!(messageHeader(&[0; 3]).is_err());
    }
}
