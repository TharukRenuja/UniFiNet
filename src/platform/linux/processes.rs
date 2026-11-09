//! pidfd lifetime identity with bounded kernel procfs start-marker reads.
#![allow(non_snake_case, non_camel_case_types)]
use crate::system::processes::{processIdentity, processImage, processStart};
use std::{
    fs::File,
    io::{self, Read},
    mem::MaybeUninit,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::{ffi::OsStringExt, fs::MetadataExt},
};
pub(crate) struct pinnedProcess {
    descriptor: OwnedFd,
}
fn openExecutable(directory: &File) -> io::Result<File> {
    let descriptor = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            c"exe".as_ptr(),
            libc::O_PATH | libc::O_CLOEXEC,
        )
    };
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(descriptor) })
}
fn sameFile(left: &File, right: &File) -> io::Result<bool> {
    let left = left.metadata()?;
    let right = right.metadata()?;
    Ok(left.dev() == right.dev() && left.ino() == right.ino())
}
impl pinnedProcess {
    #[cfg(feature = "trafficObserve")]
    pub(crate) fn executionDescriptor(&self) -> std::os::fd::BorrowedFd<'_> {
        use std::os::fd::AsFd;
        self.descriptor.as_fd()
    }
    pub(crate) fn pinImage(&self, identity: &processIdentity) -> io::Result<File> {
        self.image(identity)?;
        let directory = File::open(format!("/proc/{}", identity.processId))?;
        requireProcfs(&directory)?;
        let file = openExecutable(&directory)?;
        if !file.metadata()?.is_file() {
            return Err(invalid("Native process executable is not a regular file"));
        }
        let current = openExecutable(&directory)?;
        if !sameFile(&file, &current)? {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Process executable changed during image sample",
            ));
        }
        self.image(identity)?;
        Ok(file)
    }
    pub(crate) fn image(&self, identity: &processIdentity) -> io::Result<processImage> {
        let info = format!("/proc/self/fdinfo/{}", self.descriptor.as_raw_fd());
        checkTarget(&readProc(&info)?, identity.processId)?;
        let directory = File::open(format!("/proc/{}", identity.processId))?;
        requireProcfs(&directory)?;
        let readStart = || -> io::Result<u64> {
            let descriptor = unsafe {
                libc::openat(
                    directory.as_raw_fd(),
                    c"stat".as_ptr(),
                    libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                )
            };
            if descriptor < 0 {
                return Err(io::Error::last_os_error());
            }
            parseStart(
                &readProcFile(unsafe { File::from_raw_fd(descriptor) })?,
                identity.processId,
            )
        };
        if readStart()? != identity.start.value {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Process start changed",
            ));
        }
        let mut bytes = vec![0u8; 65536];
        let length = unsafe {
            libc::readlinkat(
                directory.as_raw_fd(),
                c"exe".as_ptr(),
                bytes.as_mut_ptr().cast(),
                bytes.len(),
            )
        };
        if length < 0 {
            return Err(io::Error::last_os_error());
        }
        if length == 0 || length as usize >= bytes.len() {
            return Err(invalid("Native executable link empty or truncated"));
        }
        bytes.truncate(length as usize);
        if readStart()? != identity.start.value || !self.isRunning()? {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Process changed during image query",
            ));
        }
        checkTarget(&readProc(&info)?, identity.processId)?;
        Ok(processImage {
            identity: identity.clone(),
            path: std::ffi::OsString::from_vec(bytes).into(),
            provider: "linuxProcfsExeLink",
        })
    }
    pub(crate) fn isRunning(&self) -> io::Result<bool> {
        loop {
            let mut descriptor = libc::pollfd {
                fd: self.descriptor.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let result = unsafe { libc::poll(&mut descriptor, 1, 0) };
            if result == 0 {
                return Ok(true);
            }
            if result < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if descriptor.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
                return Err(io::Error::other("Invalid process lifetime descriptor"));
            }
            if descriptor.revents & (libc::POLLIN | libc::POLLHUP) != 0 {
                return Ok(false);
            }
            return Err(io::Error::other("Unexpected process lifetime readiness"));
        }
    }
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn unsigned(bytes: &[u8]) -> io::Result<u64> {
    if bytes.is_empty() || bytes.len() > 20 || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(invalid("Invalid process numeric field"));
    }
    std::str::from_utf8(bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
        .parse()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}
fn parseStart(bytes: &[u8], processId: u32) -> io::Result<u64> {
    let opening = bytes
        .iter()
        .position(|value| *value == b'(')
        .ok_or_else(|| invalid("Process stat name missing"))?;
    let closing = bytes
        .iter()
        .rposition(|value| *value == b')')
        .filter(|position| *position > opening)
        .ok_or_else(|| invalid("Process stat name truncated"))?;
    if unsigned(bytes[..opening].trim_ascii())? != u64::from(processId) {
        return Err(invalid("Process stat PID mismatch"));
    }
    let start = bytes[closing + 1..]
        .split(u8::is_ascii_whitespace)
        .filter(|value| !value.is_empty())
        .nth(19)
        .ok_or_else(|| invalid("Process start marker missing"))?;
    unsigned(start)
}
fn checkTarget(bytes: &[u8], processId: u32) -> io::Result<()> {
    let mut seen = false;
    for line in bytes.split(|value| *value == b'\n') {
        if let Some(value) = line.strip_prefix(b"Pid:") {
            if seen {
                return Err(invalid("Duplicate pidfd target field"));
            }
            seen = true;
            let value = value.trim_ascii();
            if value == b"-1" {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "Process already exited",
                ));
            }
            if unsigned(value)? != u64::from(processId) {
                return Err(invalid("pidfd and procfs PID namespaces do not match"));
            }
        }
    }
    if !seen {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "pidfd target metadata unavailable",
        ));
    }
    Ok(())
}
fn readProc(path: &str) -> io::Result<Vec<u8>> {
    readProcFile(File::open(path)?)
}
fn requireProcfs(file: &File) -> io::Result<()> {
    let mut info = MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(file.as_raw_fd(), info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { info.assume_init() }.f_type != libc::PROC_SUPER_MAGIC {
        return Err(invalid("Process metadata is not from procfs"));
    }
    Ok(())
}
fn readProcFile(file: File) -> io::Result<Vec<u8>> {
    requireProcfs(&file)?;
    let mut bytes = Vec::new();
    file.take(65537).read_to_end(&mut bytes)?;
    if bytes.len() > 65536 {
        return Err(invalid("Process metadata exceeds resource limit"));
    }
    Ok(bytes)
}
pub(crate) fn openProcess(processId: u32) -> io::Result<(processIdentity, pinnedProcess)> {
    let pid = i32::try_from(processId).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Process ID out of native range",
        )
    })?;
    let descriptor = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    let native = pinnedProcess {
        descriptor: unsafe { OwnedFd::from_raw_fd(descriptor as i32) },
    };
    let bytes = readProc(&format!("/proc/{processId}/stat"))?;
    let start = parseStart(&bytes, processId)?;
    let info = readProc(&format!(
        "/proc/self/fdinfo/{}",
        native.descriptor.as_raw_fd()
    ))?;
    checkTarget(&info, processId)?;
    if !native.isRunning()? {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Process exited during identity capture",
        ));
    }
    let frequency = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if frequency <= 0 {
        return Err(io::Error::other(
            "Native process clock frequency unavailable",
        ));
    }
    Ok((
        processIdentity {
            processId,
            start: processStart {
                value: start,
                unitsPerSecond: frequency as u64,
                basis: "linuxProcStartTicks",
            },
        },
        native,
    ))
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn lifetimeDescriptorIsNotInherited() {
        let (_, process) = openProcess(std::process::id()).unwrap();
        let flags = unsafe { libc::fcntl(process.descriptor.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0);
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
    }
    #[test]
    fn imageReferenceIsPathOnlyAndNotInherited() {
        let (identity, process) = openProcess(std::process::id()).unwrap();
        let file = process.pinImage(&identity).unwrap();
        let current = process.pinImage(&identity).unwrap();
        assert!(sameFile(&file, &current).unwrap());
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0);
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        assert_ne!(flags & libc::O_PATH, 0);
    }
    #[test]
    fn statNamesAndNamespaceChecks() {
        let mut bytes = b"42 (odd) \xff(name) R ".to_vec();
        for _ in 0..18 {
            bytes.extend_from_slice(b"0 ");
        }
        bytes.extend_from_slice(b"12345 0\n");
        assert_eq!(parseStart(&bytes, 42).unwrap(), 12345);
        assert!(parseStart(&bytes, 43).is_err());
        assert!(parseStart(b"42 (x) R 0", 42).is_err());
        checkTarget(b"pos: 0\nPid:\t42\nNSpid: 42\n", 42).unwrap();
        assert!(checkTarget(b"Pid: 41\n", 42).is_err());
        assert!(checkTarget(b"Pid: 42\nPid: 42\n", 42).is_err());
        assert_eq!(
            checkTarget(b"Pid: -1\n", 42).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(
            checkTarget(b"pos: 0\n", 42).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert!(unsigned(b"+1").is_err());
        assert!(unsigned(b"18446744073709551616").is_err());
    }
}
