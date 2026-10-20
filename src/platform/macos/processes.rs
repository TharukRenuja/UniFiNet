//! Public libproc start metadata bracketed around a retained kqueue NOTE_EXIT monitor.
#![allow(non_snake_case, non_camel_case_types)]
use crate::system::processes::processStart;
use std::io;
fn startMarker(
    expectedPid: u32,
    actualPid: u32,
    zombie: bool,
    seconds: u64,
    micros: u64,
) -> io::Result<processStart> {
    if expectedPid != actualPid || micros >= 1_000_000 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid native process start metadata",
        ));
    }
    if zombie {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Process already exited",
        ));
    }
    let value = seconds
        .checked_mul(1_000_000)
        .and_then(|value| value.checked_add(micros))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Native process start marker overflows",
            )
        })?;
    Ok(processStart {
        value,
        unitsPerSecond: 1_000_000,
        basis: "macosBsdStartMicroseconds",
    })
}
fn imageBytes(buffer: &[u8], length: i32) -> io::Result<&[u8]> {
    let length = usize::try_from(length)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Negative image length"))?;
    if length == 0 || length >= buffer.len() || buffer[length] != 0 || buffer[..length].contains(&0)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid native process image length or terminator",
        ));
    }
    Ok(&buffer[..length])
}
#[cfg(target_os = "macos")]
mod native {
    use super::*;
    use crate::system::processes::processIdentity;
    use std::{
        mem::MaybeUninit,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
        ptr,
        sync::Mutex,
    };
    pub(crate) struct pinnedProcess {
        descriptor: OwnedFd,
        processId: u32,
        exited: Mutex<bool>,
    }
    fn invalid(message: &str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, message)
    }
    fn checkEvent(event: &libc::kevent, processId: u32) -> io::Result<()> {
        if event.ident != processId as usize || event.filter != libc::EVFILT_PROC {
            return Err(invalid("Unexpected process monitor event identity"));
        }
        if event.flags & libc::EV_ERROR != 0 && event.data != 0 {
            let code = i32::try_from(event.data)
                .ok()
                .filter(|value| *value > 0)
                .ok_or_else(|| invalid("Invalid native process monitor error"))?;
            return Err(io::Error::from_raw_os_error(code));
        }
        Ok(())
    }
    impl pinnedProcess {
        pub(crate) fn image(
            &self,
            identity: &processIdentity,
        ) -> io::Result<crate::system::processes::processImage> {
            use std::os::unix::ffi::OsStringExt;
            if readStart(self.processId)? != identity.start {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "Process start changed",
                ));
            }
            let mut buffer = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
            unsafe {
                *libc::__error() = 0;
            }
            let length = unsafe {
                libc::proc_pidpath(
                    self.processId as i32,
                    buffer.as_mut_ptr().cast(),
                    buffer.len() as u32,
                )
            };
            if length <= 0 {
                let error = io::Error::last_os_error();
                return Err(if error.raw_os_error() == Some(0) {
                    invalid("Native image unavailable without an error")
                } else {
                    error
                });
            }
            let bytes = imageBytes(&buffer, length)?.to_vec();
            if readStart(self.processId)? != identity.start || !self.isRunning()? {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "Process changed during image query",
                ));
            }
            Ok(crate::system::processes::processImage {
                identity: identity.clone(),
                path: std::ffi::OsString::from_vec(bytes).into(),
                provider: "macosProcPidPath",
            })
        }
        pub(crate) fn isRunning(&self) -> io::Result<bool> {
            let mut exited = self
                .exited
                .lock()
                .map_err(|_| io::Error::other("Process monitor lock poisoned"))?;
            if *exited {
                return Ok(false);
            }
            let timeout = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            loop {
                let mut event = MaybeUninit::<libc::kevent>::zeroed();
                let count = unsafe {
                    libc::kevent(
                        self.descriptor.as_raw_fd(),
                        ptr::null(),
                        0,
                        event.as_mut_ptr(),
                        1,
                        &timeout,
                    )
                };
                if count < 0 {
                    let error = io::Error::last_os_error();
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(error);
                }
                if count == 0 {
                    return Ok(true);
                }
                if count != 1 {
                    return Err(invalid("Invalid process monitor event count"));
                }
                let event = unsafe { event.assume_init() };
                checkEvent(&event, self.processId)?;
                if event.flags & libc::EV_ERROR != 0 || event.fflags & libc::NOTE_EXIT == 0 {
                    return Err(invalid("Unexpected process monitor notification"));
                }
                *exited = true;
                return Ok(false);
            }
        }
    }
    fn readStart(processId: u32) -> io::Result<processStart> {
        let mut info = MaybeUninit::<libc::proc_bsdinfo>::zeroed();
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
        unsafe {
            *libc::__error() = 0;
        }
        let bytes = unsafe {
            libc::proc_pidinfo(
                processId as i32,
                libc::PROC_PIDTBSDINFO,
                0,
                info.as_mut_ptr().cast(),
                size,
            )
        };
        if bytes <= 0 {
            let error = io::Error::last_os_error();
            return Err(if error.raw_os_error() == Some(0) {
                invalid("Native process metadata unavailable without an error")
            } else {
                error
            });
        }
        if bytes != size {
            return Err(invalid("Incomplete native process metadata"));
        }
        let info = unsafe { info.assume_init() };
        startMarker(
            processId,
            info.pbi_pid,
            info.pbi_status == libc::SZOMB,
            info.pbi_start_tvsec,
            info.pbi_start_tvusec,
        )
    }
    pub(crate) fn openProcess(processId: u32) -> io::Result<(processIdentity, pinnedProcess)> {
        i32::try_from(processId).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Process ID exceeds native range",
            )
        })?;
        let before = readStart(processId)?;
        let descriptor = unsafe { libc::kqueue() };
        if descriptor < 0 {
            return Err(io::Error::last_os_error());
        }
        let descriptor = unsafe { OwnedFd::from_raw_fd(descriptor) };
        let descriptorFlags = unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETFD) };
        if descriptorFlags < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe {
            libc::fcntl(
                descriptor.as_raw_fd(),
                libc::F_SETFD,
                descriptorFlags | libc::FD_CLOEXEC,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        let change = libc::kevent {
            ident: processId as usize,
            filter: libc::EVFILT_PROC,
            flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_ONESHOT | libc::EV_RECEIPT,
            fflags: libc::NOTE_EXIT,
            data: 0,
            udata: ptr::null_mut(),
        };
        let timeout = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let mut receipt = MaybeUninit::<libc::kevent>::zeroed();
        let count = unsafe {
            libc::kevent(
                descriptor.as_raw_fd(),
                &change,
                1,
                receipt.as_mut_ptr(),
                1,
                &timeout,
            )
        };
        // Do not retry a possibly applied registration by PID after interruption.
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        if count != 1 {
            return Err(invalid("Process monitor registration receipt missing"));
        }
        let receipt = unsafe { receipt.assume_init() };
        checkEvent(&receipt, processId)?;
        if receipt.flags & libc::EV_ERROR == 0 || receipt.data != 0 {
            return Err(invalid("Invalid process monitor registration receipt"));
        }
        let after = readStart(processId)?;
        if before != after {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Process changed during monitor setup",
            ));
        }
        let native = pinnedProcess {
            descriptor,
            processId,
            exited: Mutex::new(false),
        };
        if !native.isRunning()? {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Process exited during monitor setup",
            ));
        }
        Ok((
            processIdentity {
                processId,
                start: after,
            },
            native,
        ))
    }
    #[cfg(test)]
    mod checks {
        use super::*;
        #[test]
        fn monitorDescriptorClosesOnExec() {
            let (_, process) = openProcess(std::process::id()).unwrap();
            let flags = unsafe { libc::fcntl(process.descriptor.as_raw_fd(), libc::F_GETFD) };
            assert!(flags >= 0);
            assert_ne!(flags & libc::FD_CLOEXEC, 0);
        }
        #[test]
        fn nativeMonitorValidatesReceiptIdentityAndErrors() {
            let mut event = libc::kevent {
                ident: 12,
                filter: libc::EVFILT_PROC,
                flags: libc::EV_ERROR,
                fflags: 0,
                data: 0,
                udata: ptr::null_mut(),
            };
            checkEvent(&event, 12).unwrap();
            assert!(checkEvent(&event, 13).is_err());
            event.filter = libc::EVFILT_READ;
            assert!(checkEvent(&event, 12).is_err());
            event.filter = libc::EVFILT_PROC;
            event.data = libc::ESRCH as isize;
            assert_eq!(
                checkEvent(&event, 12).unwrap_err().raw_os_error(),
                Some(libc::ESRCH)
            );
            event.data = -1;
            assert_eq!(
                checkEvent(&event, 12).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }
}
#[cfg(target_os = "macos")]
pub(crate) use native::{openProcess, pinnedProcess};
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn imageBytesRequireNativeLengthAndPreserveNonUtf8() {
        assert_eq!(imageBytes(b"/tmp/\xff\0", 6).unwrap(), b"/tmp/\xff");
        for (buffer, length) in [
            (b"x\0".as_slice(), 0),
            (b"x\0", 2),
            (b"x", 1),
            (b"a\0b\0", 3),
            (b"x\0", -1),
        ] {
            assert!(imageBytes(buffer, length).is_err());
        }
    }
    #[test]
    fn startMarkersRetainNativePrecisionAndValidateFields() {
        let marker = startMarker(12, 12, false, 123, 456).unwrap();
        assert_eq!(marker.value, 123000456);
        assert_eq!(marker.unitsPerSecond, 1_000_000);
        assert_eq!(marker.basis, "macosBsdStartMicroseconds");
        assert!(startMarker(12, 13, false, 123, 456).is_err());
        assert_eq!(
            startMarker(12, 12, true, 123, 456).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert!(startMarker(12, 12, false, 123, 1_000_000).is_err());
        assert!(startMarker(12, 12, false, u64::MAX, 0).is_err());
    }
}
