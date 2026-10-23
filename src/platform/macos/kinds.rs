//! Public routing interface type evidence; no inference from utun/ppp names.
#![allow(non_snake_case)]
#[cfg(target_os = "macos")]
fn decode(
    bytes: &[u8],
    deadline: std::time::Instant,
    limit: usize,
) -> std::io::Result<(Vec<crate::system::links::interfaceKind>, bool)> {
    use crate::{
        platform::macosRouting::messageHeader,
        system::{links::interfaceKind, timeout::remaining},
    };
    use std::io;
    let mut offset = 0;
    let mut records = Vec::new();
    let mut seen = std::collections::HashSet::new();
    while offset < bytes.len() {
        remaining(deadline)?;
        let (length, kind) = messageHeader(&bytes[offset..])?;
        if i32::from(kind) == libc::RTM_IFINFO2 {
            if length < size_of::<libc::if_msghdr2>() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Short native link-kind message",
                ));
            }
            let row = unsafe {
                bytes
                    .as_ptr()
                    .add(offset)
                    .cast::<libc::if_msghdr2>()
                    .read_unaligned()
            };
            if row.ifm_index == 0 || !seen.insert(row.ifm_index) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Invalid native interface index",
                ));
            }
            if records.len() == limit {
                return Ok((records, true));
            }
            records.push(interfaceKind {
                interfaceIndex: u32::from(row.ifm_index),
                nativeInterfaceId: None,
                nativeType: u32::from(row.ifm_data.ifi_type),
                nativeKind: None,
                nativeTunnelType: None,
            });
        }
        offset += length;
    }
    remaining(deadline)?;
    Ok((records, false))
}

#[cfg(target_os = "macos")]
pub(crate) fn read(
    deadline: std::time::Instant,
    limit: usize,
) -> std::io::Result<(Vec<crate::system::links::interfaceKind>, bool)> {
    use crate::platform::macosRouting::readRouting;
    let bytes = readRouting(
        [libc::CTL_NET, libc::PF_ROUTE, 0, 0, libc::NET_RT_IFLIST2, 0],
        deadline,
    )?;
    decode(&bytes, deadline, limit)
}
#[cfg(all(test, target_os = "macos"))]
mod checks {
    use super::*;
    #[test]
    fn nativeIftIsPreservedAndMalformedRowsFail() {
        let length = size_of::<libc::if_msghdr2>();
        let mut bytes = vec![0; length];
        bytes[..2].copy_from_slice(&(length as u16).to_ne_bytes());
        bytes[2] = libc::RTM_VERSION as u8;
        bytes[3] = libc::RTM_IFINFO2 as u8;
        let index = std::mem::offset_of!(libc::if_msghdr2, ifm_index);
        bytes[index..index + 2].copy_from_slice(&7u16.to_ne_bytes());
        let kind = std::mem::offset_of!(libc::if_msghdr2, ifm_data)
            + std::mem::offset_of!(libc::if_data64, ifi_type);
        bytes[kind] = 255;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        let (rows, truncated) = decode(&bytes, deadline, 1).unwrap();
        assert_eq!(rows[0].nativeType, 255);
        assert_eq!(rows[0].nativeKind, None);
        assert!(!truncated);
        let mut duplicate = bytes.clone();
        duplicate.extend_from_slice(&bytes);
        assert!(decode(&duplicate, deadline, 4).is_err());
        bytes[index..index + 2].fill(0);
        assert!(decode(&bytes, deadline, 1).is_err());
        assert!(decode(&[0; 3], deadline, 1).is_err());
    }
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "explicit read-only native interface-kind inventory"]
    fn nativeKinds() {
        let snapshot =
            crate::system::links::listInterfaceKinds(std::time::Duration::from_secs(3), 128)
                .unwrap();
        assert!(snapshot.records.len() <= 128);
        assert!(snapshot.records.iter().all(|row| row.interfaceIndex != 0));
        println!(
            "native kind records={} truncated={}",
            snapshot.records.len(),
            snapshot.truncated
        );
    }
}
