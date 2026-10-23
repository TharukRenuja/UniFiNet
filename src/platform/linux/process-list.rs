//! PID candidates from a verified procfs directory, without opening target process files.
#![allow(non_snake_case)]
use crate::system::{
    processes::{finishProcessList, processSnapshot},
    timeout::remaining,
};
use std::{fs::File, io, os::fd::AsRawFd, os::unix::ffi::OsStrExt, time::Instant};
pub(crate) fn listProcesses(deadline: Instant, maxRecords: usize) -> io::Result<processSnapshot> {
    let directory = File::open("/proc")?;
    let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(directory.as_raw_fd(), info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { info.assume_init() }.f_type != libc::PROC_SUPER_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Process inventory requires procfs",
        ));
    }
    let entries = std::fs::read_dir(format!("/proc/self/fd/{}", directory.as_raw_fd()))?;
    let mut processIds = Vec::with_capacity(maxRecords + 1);
    let mut incomplete = false;
    for (index, entry) in entries.enumerate() {
        remaining(deadline)?;
        if index >= 65536 {
            incomplete = true;
            break;
        }
        let name = entry?.file_name();
        let bytes = name.as_bytes();
        if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
            continue;
        }
        let value = std::str::from_utf8(bytes)
            .ok()
            .and_then(|text| text.parse::<u32>().ok())
            .filter(|value| *value > 0)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "Invalid procfs PID entry")
            })?;
        processIds.push(value);
        if processIds.len() > maxRecords {
            incomplete = true;
            break;
        }
    }
    Ok(finishProcessList(
        "linuxProcfsPids",
        processIds,
        maxRecords,
        incomplete,
    ))
}
