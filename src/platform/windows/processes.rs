//! Limited-query, non-inheritable Windows process handle and creation FILETIME.
#![allow(non_snake_case, non_camel_case_types)]
use crate::system::processes::{processIdentity, processImage, processStart};
use std::{
    io,
    os::windows::{
        ffi::OsStringExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
};
use windows_sys::Win32::{
    Foundation::{FILETIME, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        QueryFullProcessImageNameW, WaitForSingleObject,
    },
};
pub(crate) struct pinnedProcess {
    handle: OwnedHandle,
}
impl pinnedProcess {
    pub(crate) fn image(&self, identity: &processIdentity) -> io::Result<processImage> {
        let mut buffer = vec![0u16; 32768];
        let mut length = buffer.len() as u32;
        if unsafe {
            QueryFullProcessImageNameW(
                self.handle.as_raw_handle(),
                0,
                buffer.as_mut_ptr(),
                &mut length,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let path = decodeImagePath(&buffer, length)?;
        if !self.isRunning()? {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Process exited during image query",
            ));
        }
        Ok(processImage {
            identity: identity.clone(),
            path,
            provider: "windowsWin32ProcessImage",
        })
    }
    pub(crate) fn isRunning(&self) -> io::Result<bool> {
        match unsafe { WaitForSingleObject(self.handle.as_raw_handle(), 0) } {
            WAIT_OBJECT_0 => Ok(false),
            WAIT_TIMEOUT => Ok(true),
            WAIT_FAILED => Err(io::Error::last_os_error()),
            _ => Err(io::Error::other("Unexpected process handle wait result")),
        }
    }
}
pub(crate) fn openProcess(processId: u32) -> io::Result<(processIdentity, pinnedProcess)> {
    let handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            processId,
        )
    };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    let native = pinnedProcess {
        handle: unsafe { OwnedHandle::from_raw_handle(handle) },
    };
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    if unsafe {
        GetProcessTimes(
            native.handle.as_raw_handle(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if !native.isRunning()? {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Process exited during identity capture",
        ));
    }
    let value = (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime);
    Ok((
        processIdentity {
            processId,
            start: processStart {
                value,
                unitsPerSecond: 10_000_000,
                basis: "windowsFiletime100ns",
            },
        },
        native,
    ))
}

fn decodeImagePath(buffer: &[u16], length: u32) -> io::Result<std::path::PathBuf> {
    let length = length as usize;
    if length == 0 || length >= buffer.len() || buffer[length] != 0 || buffer[..length].contains(&0)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid native process image length or terminator",
        ));
    }
    Ok(std::ffi::OsString::from_wide(&buffer[..length]).into())
}
#[cfg(test)]
mod checks {
    use super::*;
    use std::os::windows::ffi::OsStrExt;
    #[test]
    fn imagePathCountsAndUtf16RemainNative() {
        let bytes = [67, 58, 92, 0xd800, 0];
        assert_eq!(
            decodeImagePath(&bytes, 4)
                .unwrap()
                .as_os_str()
                .encode_wide()
                .collect::<Vec<_>>(),
            bytes[..4]
        );
        for (buffer, length) in [
            (&bytes[..], 0),
            (&bytes[..], 5),
            (&[67, 0, 68, 0][..], 3),
            (&[67, 68][..], 1),
        ] {
            assert!(decodeImagePath(buffer, length).is_err());
        }
    }
}
