//! Public libproc descriptor-list ABI. No socket details or process-generation claims.
#![allow(non_snake_case)]
use crate::system::sockets::{socketDescriptor, socketDescriptors};
use std::io;
fn selectDescriptors(
    processId: u32,
    rows: impl IntoIterator<Item = (i32, u32)>,
    maxRecords: usize,
    scanTruncated: bool,
) -> io::Result<socketDescriptors> {
    let mut records = Vec::new();
    let mut truncated = scanTruncated;
    for (descriptor, kind) in rows {
        if descriptor < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Negative native descriptor",
            ));
        }
        if kind == 2 {
            // PROX_FDTYPE_SOCKET in the public proc_info.h ABI.
            if records.len() == maxRecords {
                truncated = true;
                break;
            }
            records.push(socketDescriptor {
                descriptor: descriptor as u32,
                nativeInode: None,
            });
        }
    }
    Ok(socketDescriptors {
        provider: "macosProcDescriptors",
        processId,
        records,
        truncated,
    })
}
fn descriptorCount(bytes: i32, capacity: usize, rowSize: usize) -> io::Result<usize> {
    let bytes = usize::try_from(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Negative native descriptor-list size",
        )
    })?;
    if rowSize == 0 || bytes > capacity || bytes % rowSize != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid native descriptor-list size",
        ));
    }
    Ok(bytes / rowSize)
}
#[cfg(target_os = "macos")]
pub(crate) fn listSocketDescriptors(
    processId: u32,
    deadline: std::time::Instant,
    maxRecords: usize,
) -> io::Result<socketDescriptors> {
    use crate::system::sockets::remaining;
    remaining(deadline)?;
    // Native call copies at most this bounded buffer; a full buffer is conservatively incomplete.
    let mut rows: Vec<libc::proc_fdinfo> = (0..65536)
        .map(|_| libc::proc_fdinfo {
            proc_fd: 0,
            proc_fdtype: 0,
        })
        .collect();
    let byteLength = i32::try_from(rows.len() * std::mem::size_of::<libc::proc_fdinfo>()).unwrap();
    unsafe {
        *libc::__error() = 0;
    }
    let bytes = unsafe {
        libc::proc_pidinfo(
            processId as i32,
            libc::PROC_PIDLISTFDS,
            0,
            rows.as_mut_ptr().cast(),
            byteLength,
        )
    };
    let error = io::Error::last_os_error();
    if bytes < 0 || (bytes == 0 && error.raw_os_error() != Some(0)) {
        return Err(error);
    }
    remaining(deadline)?;
    let count = descriptorCount(
        bytes,
        byteLength as usize,
        std::mem::size_of::<libc::proc_fdinfo>(),
    )?;
    let result = selectDescriptors(
        processId,
        rows[..count]
            .iter()
            .map(|row| (row.proc_fd, row.proc_fdtype)),
        maxRecords,
        bytes == byteLength,
    )?;
    remaining(deadline)?;
    Ok(result)
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn nativeByteCountsAreChecked() {
        assert_eq!(descriptorCount(16, 32, 8).unwrap(), 2);
        assert_eq!(descriptorCount(0, 32, 8).unwrap(), 0);
        for bytes in [-1, 1, 7, 9, 40] {
            assert!(descriptorCount(bytes, 32, 8).is_err());
        }
        assert!(descriptorCount(0, 32, 0).is_err());
    }
    #[test]
    fn nativeTypesLimitsAndUnknownMetadata() {
        let result = selectDescriptors(42, [(0, 1), (1, 2), (2, 77), (3, 2)], 2, false).unwrap();
        assert_eq!(
            result
                .records
                .iter()
                .map(|row| row.descriptor)
                .collect::<Vec<_>>(),
            vec![1, 3]
        );
        assert!(!result.truncated);
        assert!(result.records.iter().all(|row| row.nativeInode.is_none()));
        assert!(
            selectDescriptors(42, [(1, 2), (2, 2)], 1, false)
                .unwrap()
                .truncated
        );
        assert!(selectDescriptors(42, [], 1, true).unwrap().truncated);
        assert!(selectDescriptors(42, [(-1, 2)], 1, false).is_err());
    }
}
