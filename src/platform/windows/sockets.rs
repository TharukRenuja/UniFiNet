//! Read-only IP Helper owner-PID tables. Native calls have no cancellation API.
#![allow(non_snake_case)]
use super::model;
use crate::system::sockets::{
    addressFamily, remaining, socketProtocol, socketRecord, socketSnapshot,
};
use std::{
    ffi::c_void,
    io,
    mem::{MaybeUninit, offset_of, size_of},
    time::Instant,
};
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS},
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
        MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    },
    Networking::WinSock::{AF_INET, AF_INET6},
};
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn fetchTable(
    deadline: Instant,
    mut call: impl FnMut(*mut c_void, *mut u32) -> u32,
) -> io::Result<(Vec<MaybeUninit<u64>>, usize)> {
    let mut required = 16 * 1024u32;
    for _ in 0..3 {
        remaining(deadline)?;
        if required < 4 || required > 16 * 1024 * 1024 {
            return Err(invalid("Native socket table buffer exceeds limit"));
        }
        let mut buffer =
            vec![MaybeUninit::<u64>::zeroed(); (required as usize).div_ceil(size_of::<u64>())];
        let status = call(buffer.as_mut_ptr().cast(), &mut required);
        remaining(deadline)?;
        match status {
            ERROR_INSUFFICIENT_BUFFER => continue,
            ERROR_SUCCESS => {
                if required < 4 || required as usize > std::mem::size_of_val(buffer.as_slice()) {
                    return Err(invalid("Inconsistent native socket table size"));
                }
                return Ok((buffer, required as usize));
            }
            code => return Err(io::Error::from_raw_os_error(code as i32)),
        }
    }
    Err(io::Error::from_raw_os_error(
        ERROR_INSUFFICIENT_BUFFER as i32,
    ))
}
// T is restricted by callers to integer-only Windows ABI row types.
unsafe fn readRow<T: Copy>(
    buffer: &[MaybeUninit<u64>],
    bytes: usize,
    offset: usize,
) -> io::Result<T> {
    if bytes > std::mem::size_of_val(buffer)
        || offset
            .checked_add(size_of::<T>())
            .is_none_or(|end| end > bytes)
    {
        return Err(invalid("Native socket row outside table allocation"));
    }
    Ok(unsafe {
        buffer
            .as_ptr()
            .cast::<u8>()
            .add(offset)
            .cast::<T>()
            .read_unaligned()
    })
}
fn rows<T: Copy>(
    buffer: &[MaybeUninit<u64>],
    bytes: usize,
    offset: usize,
    limit: usize,
    deadline: Instant,
    translate: impl Fn(T) -> socketRecord,
) -> io::Result<(Vec<socketRecord>, bool)> {
    let count = unsafe { readRow::<u32>(buffer, bytes, 0)? } as usize;
    let required = count
        .checked_mul(size_of::<T>())
        .and_then(|size| offset.checked_add(size))
        .ok_or_else(|| invalid("Native socket table count overflow"))?;
    if offset < 4 || required > bytes {
        return Err(invalid("Native socket table count exceeds its buffer"));
    }
    let mut records = Vec::with_capacity(count.min(limit));
    for index in 0..count.min(limit) {
        remaining(deadline)?;
        let row = unsafe { readRow::<T>(buffer, bytes, offset + index * size_of::<T>())? };
        records.push(translate(row));
    }
    remaining(deadline)?;
    Ok((records, count > limit))
}
pub(crate) fn listSockets(
    family: addressFamily,
    protocol: socketProtocol,
    deadline: Instant,
    limit: usize,
) -> io::Result<socketSnapshot> {
    let nativeFamily = if family == addressFamily::ipv4 {
        AF_INET
    } else {
        AF_INET6
    } as u32;
    let (buffer, bytes) = fetchTable(deadline, |pointer, size| unsafe {
        match protocol {
            socketProtocol::tcp => {
                GetExtendedTcpTable(pointer, size, 0, nativeFamily, TCP_TABLE_OWNER_PID_ALL, 0)
            }
            socketProtocol::udp => {
                GetExtendedUdpTable(pointer, size, 0, nativeFamily, UDP_TABLE_OWNER_PID, 0)
            }
        }
    })?;
    let (records, truncated) = match (family, protocol) {
        (addressFamily::ipv4, socketProtocol::tcp) => rows::<MIB_TCPROW_OWNER_PID>(
            &buffer,
            bytes,
            offset_of!(MIB_TCPTABLE_OWNER_PID, table),
            limit,
            deadline,
            |row| {
                model::tcp(
                    model::ipv4(row.dwLocalAddr, row.dwLocalPort),
                    model::ipv4(row.dwRemoteAddr, row.dwRemotePort),
                    row.dwState,
                    row.dwOwningPid,
                )
            },
        ),
        (addressFamily::ipv6, socketProtocol::tcp) => rows::<MIB_TCP6ROW_OWNER_PID>(
            &buffer,
            bytes,
            offset_of!(MIB_TCP6TABLE_OWNER_PID, table),
            limit,
            deadline,
            |row| {
                model::tcp(
                    model::ipv6(row.ucLocalAddr, row.dwLocalPort, row.dwLocalScopeId),
                    model::ipv6(row.ucRemoteAddr, row.dwRemotePort, row.dwRemoteScopeId),
                    row.dwState,
                    row.dwOwningPid,
                )
            },
        ),
        (addressFamily::ipv4, socketProtocol::udp) => rows::<MIB_UDPROW_OWNER_PID>(
            &buffer,
            bytes,
            offset_of!(MIB_UDPTABLE_OWNER_PID, table),
            limit,
            deadline,
            |row| {
                model::udp(
                    model::ipv4(row.dwLocalAddr, row.dwLocalPort),
                    row.dwOwningPid,
                )
            },
        ),
        (addressFamily::ipv6, socketProtocol::udp) => rows::<MIB_UDP6ROW_OWNER_PID>(
            &buffer,
            bytes,
            offset_of!(MIB_UDP6TABLE_OWNER_PID, table),
            limit,
            deadline,
            |row| {
                model::udp(
                    model::ipv6(row.ucLocalAddr, row.dwLocalPort, row.dwLocalScopeId),
                    row.dwOwningPid,
                )
            },
        ),
    }?;
    Ok(socketSnapshot {
        provider: "windowsIpHelper",
        family,
        protocol,
        records,
        truncated,
    })
}
#[cfg(test)]
mod checks {
    use super::*;
    use std::time::Duration;
    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(3)
    }
    #[test]
    fn tableBoundsAndTruncation() {
        let offset = offset_of!(MIB_UDPTABLE_OWNER_PID, table);
        let size = offset + 2 * size_of::<MIB_UDPROW_OWNER_PID>();
        let mut buffer = vec![MaybeUninit::<u64>::zeroed(); size.div_ceil(8)];
        unsafe {
            let base = buffer.as_mut_ptr().cast::<u8>();
            base.cast::<u32>().write_unaligned(2);
            for index in 0..2 {
                base.add(offset + index * size_of::<MIB_UDPROW_OWNER_PID>())
                    .cast::<MIB_UDPROW_OWNER_PID>()
                    .write_unaligned(MIB_UDPROW_OWNER_PID {
                        dwLocalAddr: u32::from_ne_bytes([127, 0, 0, 1]),
                        dwLocalPort: u32::from(53u16.to_be()),
                        dwOwningPid: 42,
                    });
            }
        }
        let convert = |row: MIB_UDPROW_OWNER_PID| {
            model::udp(
                model::ipv4(row.dwLocalAddr, row.dwLocalPort),
                row.dwOwningPid,
            )
        };
        let (records, truncated) = rows(&buffer, size, offset, 1, deadline(), convert).unwrap();
        assert_eq!(records.len(), 1);
        assert!(truncated);
        assert!(rows(&buffer, size - 1, offset, 10, deadline(), convert).is_err());
        unsafe {
            buffer.as_mut_ptr().cast::<u32>().write_unaligned(u32::MAX);
        }
        assert!(rows(&buffer, size, offset, 10, deadline(), convert).is_err());
    }
    #[test]
    fn nativeFailureAndRetryBounds() {
        let error = fetchTable(deadline(), |_, _| 5).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(5));
        let mut calls = 0;
        assert!(
            fetchTable(deadline(), |_, _| {
                calls += 1;
                ERROR_INSUFFICIENT_BUFFER
            })
            .is_err()
        );
        assert_eq!(calls, 3);
        assert!(
            fetchTable(deadline(), |_, size| {
                unsafe { *size = u32::MAX };
                ERROR_INSUFFICIENT_BUFFER
            })
            .is_err()
        );
        assert_eq!(
            fetchTable(Instant::now() - Duration::from_secs(1), |_, _| panic!(
                "Expired query called native API"
            ))
            .unwrap_err()
            .kind(),
            io::ErrorKind::TimedOut
        );
    }
}
