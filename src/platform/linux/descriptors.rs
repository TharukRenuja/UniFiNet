//! Bounded procfs descriptor association, without claims of process generation identity.
#![allow(non_snake_case)]
use crate::system::sockets::{remaining, socketDescriptor, socketDescriptors};
use std::{
    fs, io,
    mem::MaybeUninit,
    os::{fd::AsRawFd, unix::ffi::OsStrExt},
    time::Instant,
};
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn inode(bytes: &[u8]) -> io::Result<Option<u64>> {
    let Some(value) = bytes.strip_prefix(b"socket:[") else {
        return Ok(None);
    };
    let value = value
        .strip_suffix(b"]")
        .ok_or_else(|| invalid("Malformed socket inode link"))?;
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return Err(invalid("Invalid socket inode"));
    }
    let value = std::str::from_utf8(value)
        .map_err(|_| invalid("Invalid socket inode"))?
        .parse::<u64>()
        .map_err(|_| invalid("Socket inode out of range"))?;
    if value == 0 {
        return Err(invalid("Zero socket inode"));
    }
    Ok(Some(value))
}
pub(crate) fn listSocketDescriptors(
    processId: u32,
    deadline: Instant,
    maxRecords: usize,
) -> io::Result<socketDescriptors> {
    let namespacePid = fs::read_link("/proc/self")?;
    let namespacePid = namespacePid
        .to_str()
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or_else(|| invalid("Invalid procfs namespace identity"))?;
    if namespacePid != std::process::id() {
        return Err(invalid("Procfs and caller PID namespaces do not match"));
    }
    let path = format!("/proc/{processId}/fd");
    let directory = fs::File::open(&path)?;
    let mut info = MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(directory.as_raw_fd(), info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { info.assume_init() }.f_type != libc::PROC_SUPER_MAGIC {
        return Err(invalid("Descriptor metadata is not from procfs"));
    }
    // Keep lookups anchored to the opened directory even if the numeric PID is reused.
    let entries = fs::read_dir(format!("/proc/self/fd/{}", directory.as_raw_fd()))?;
    let mut records = Vec::new();
    let mut truncated = false;
    for (index, entry) in entries.enumerate() {
        remaining(deadline)?;
        if index >= 65536 {
            truncated = true;
            break;
        }
        let entry = entry?;
        let name = entry.file_name();
        let name = name.as_bytes();
        if name.is_empty() || !name.iter().all(u8::is_ascii_digit) {
            return Err(invalid("Invalid procfs descriptor name"));
        }
        let descriptor = std::str::from_utf8(name)
            .map_err(|_| invalid("Invalid descriptor name"))?
            .parse()
            .map_err(|_| invalid("Descriptor out of range"))?;
        let link = fs::read_link(entry.path())?;
        if let Some(nativeInode) = inode(link.as_os_str().as_bytes())? {
            if records.len() == maxRecords {
                truncated = true;
                break;
            }
            records.push(socketDescriptor {
                descriptor,
                nativeInode: Some(nativeInode),
            });
        }
    }
    remaining(deadline)?;
    Ok(socketDescriptors {
        provider: "linuxProcDescriptors",
        processId,
        records,
        truncated,
    })
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn onlyStrictSocketLinksAreAccepted() {
        assert_eq!(inode(b"socket:[1234]").unwrap(), Some(1234));
        assert_eq!(inode(b"/a/private/path").unwrap(), None);
        assert_eq!(inode(b"pipe:[42]").unwrap(), None);
        for value in [
            b"socket:[]".as_slice(),
            b"socket:[0]",
            b"socket:[-1]",
            b"socket:[+1]",
            b"socket:[1",
            b"socket:[18446744073709551616]",
        ] {
            assert!(inode(value).is_err());
        }
    }
}
