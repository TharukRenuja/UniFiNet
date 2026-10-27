//! WinDivert 2.x explicit no-install diagnostic handle. No packet capture backend yet.
#![allow(non_snake_case, non_camel_case_types)]
use crate::diagnostics::driver::{packetDriverVersion, validateDriverPath};
use std::{
    ffi::{CStr, c_void},
    io,
    os::windows::ffi::OsStrExt,
    path::Path,
    ptr,
};
use windows_sys::Win32::{
    Foundation::{FreeLibrary, HMODULE, INVALID_HANDLE_VALUE},
    System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
        LoadLibraryExW,
    },
};
type openApi = unsafe extern "C" fn(*const i8, i32, i16, u64) -> *mut c_void;
type closeApi = unsafe extern "C" fn(*mut c_void) -> i32;
type parameterApi = unsafe extern "C" fn(*mut c_void, i32, *mut u64) -> i32;
struct library(HMODULE);
impl Drop for library {
    fn drop(&mut self) {
        unsafe {
            FreeLibrary(self.0);
        }
    }
}
struct api {
    open: openApi,
    close: closeApi,
    parameter: parameterApi,
    library: library,
}
impl api {
    fn load(path: &Path) -> io::Result<Self> {
        let mut name = path
            .as_os_str()
            .encode_wide()
            .take(32767)
            .collect::<Vec<_>>();
        validateDriverPath(&name)?;
        name.push(0);
        let module = unsafe {
            LoadLibraryExW(
                name.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }
        let guard = library(module);
        macro_rules! symbol {
            ($name:literal,$kind:ty) => {{
                let address = unsafe {
                    GetProcAddress(
                        module,
                        CStr::from_bytes_with_nul($name).unwrap().as_ptr().cast(),
                    )
                }
                .ok_or_else(io::Error::last_os_error)?;
                unsafe {
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, $kind>(address)
                }
            }};
        }
        Ok(Self {
            open: symbol!(b"WinDivertOpen\0", openApi),
            close: symbol!(b"WinDivertClose\0", closeApi),
            parameter: symbol!(b"WinDivertGetParam\0", parameterApi),
            library: guard,
        })
    }
}
struct session<'a> {
    handle: Option<*mut c_void>,
    api: &'a api,
}
impl session<'_> {
    fn parameter(&self, index: i32) -> io::Result<u64> {
        let mut value = 0;
        if unsafe {
            (self.api.parameter)(
                self.handle.expect("open diagnostic session"),
                index,
                &mut value,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(value)
    }
    fn close(mut self) -> io::Result<()> {
        let handle = self.handle.take().expect("open diagnostic session");
        if unsafe { (self.api.close)(handle) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
impl Drop for session<'_> {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            unsafe {
                (self.api.close)(handle);
            }
        }
    }
}
pub(crate) fn probe(path: &Path) -> io::Result<packetDriverVersion> {
    super::firewall::requireNonImpersonated()?;
    let api = api::load(path)?;
    let handle = unsafe { (api.open)(c"false".as_ptr(), 0, 0, 0x10) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let session = session {
        handle: Some(handle),
        api: &api,
    };
    let version = packetDriverVersion {
        major: session.parameter(3)?,
        minor: session.parameter(4)?,
    };
    if version.major != 2 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Only WinDivert driver major version 2 is supported",
        ));
    }
    session.close()?;
    Ok(version)
}

#[repr(C, align(8))]
struct packetAddress([u8; 80]);
struct receiveBuffers {
    packet: Vec<u8>,
    address: packetAddress,
    addressLength: u32,
    received: u32,
    overlapped: windows_sys::Win32::System::IO::OVERLAPPED,
}
struct event(windows_sys::Win32::Foundation::HANDLE);
impl Drop for event {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}
struct receiveOperation<'a, 'b> {
    session: &'a session<'b>,
    buffers: Box<receiveBuffers>,
    event: event,
    pending: bool,
}
impl receiveOperation<'_, '_> {
    fn complete(&mut self) -> io::Result<u32> {
        use windows_sys::Win32::{
            Foundation::ERROR_IO_INCOMPLETE, System::IO::GetOverlappedResult,
        };
        loop {
            let mut count = 0;
            let result = unsafe {
                GetOverlappedResult(
                    self.session.handle.expect("owned live session"),
                    &self.buffers.overlapped,
                    &mut count,
                    1,
                )
            };
            if result != 0 {
                self.pending = false;
                return Ok(count);
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_IO_INCOMPLETE as i32) {
                continue;
            }
            // Live owned handles/storage make this a completed I/O status, not early cancellation.
            self.pending = false;
            return Err(error);
        }
    }
    fn cancelAndDrain(&mut self) -> io::Result<u32> {
        // Cancellation may race completion or fail; storage stays owned until the wait completes.
        unsafe {
            windows_sys::Win32::System::IO::CancelIoEx(
                self.session.handle.expect("owned live session"),
                &self.buffers.overlapped,
            );
        }
        self.complete()
    }
}
impl Drop for receiveOperation<'_, '_> {
    fn drop(&mut self) {
        if self.pending {
            let _ = self.cancelAndDrain();
        }
    }
}
type receiveApi = unsafe extern "C" fn(
    *mut c_void,
    *mut c_void,
    u32,
    *mut u32,
    u64,
    *mut c_void,
    *mut u32,
    *mut windows_sys::Win32::System::IO::OVERLAPPED,
) -> i32;
pub(crate) fn probeCancellation(path: &Path, milliseconds: u32) -> io::Result<std::time::Duration> {
    use windows_sys::Win32::{
        Foundation::{ERROR_IO_PENDING, ERROR_OPERATION_ABORTED, WAIT_OBJECT_0, WAIT_TIMEOUT},
        System::Threading::{CreateEventW, WaitForSingleObject},
    };
    super::firewall::requireNonImpersonated()?;
    let api = api::load(path)?;
    let address = unsafe { GetProcAddress(api.library.0, c"WinDivertRecvEx".as_ptr().cast()) }
        .ok_or_else(io::Error::last_os_error)?;
    let receive =
        unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, receiveApi>(address) };
    let handle = unsafe { (api.open)(c"false".as_ptr(), 0, 0, 0x10) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let session = session {
        handle: Some(handle),
        api: &api,
    };
    if session.parameter(3)? != 2 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Only WinDivert driver major version 2 is supported",
        ));
    }
    let nativeEvent = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if nativeEvent.is_null() {
        return Err(io::Error::last_os_error());
    }
    let completionEvent = event(nativeEvent);
    let mut buffers = Box::new(receiveBuffers {
        packet: vec![0; 65575],
        address: packetAddress([0; 80]),
        addressLength: 80,
        received: 0,
        overlapped: unsafe { std::mem::zeroed() },
    });
    buffers.overlapped.hEvent = completionEvent.0;
    let mut operation = receiveOperation {
        session: &session,
        buffers,
        event: completionEvent,
        pending: false,
    };
    let started = std::time::Instant::now();
    let data = &mut operation.buffers;
    let submitted = unsafe {
        receive(
            handle,
            data.packet.as_mut_ptr().cast(),
            data.packet.len() as u32,
            &mut data.received,
            0,
            (&mut data.address as *mut packetAddress).cast(),
            &mut data.addressLength,
            &mut data.overlapped,
        )
    };
    if submitted != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "False-filter receive completed unexpectedly",
        ));
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
        return Err(error);
    }
    operation.pending = true;
    let waited = unsafe { WaitForSingleObject(operation.event.0, milliseconds) };
    if waited != WAIT_TIMEOUT {
        let failure = if waited == WAIT_OBJECT_0 {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "False-filter receive signaled unexpectedly",
            )
        } else {
            io::Error::last_os_error()
        };
        let _ = operation.cancelAndDrain();
        return Err(failure);
    }
    let result = operation.cancelAndDrain();
    drop(operation);
    session.close()?;
    match result {
        Err(error) if error.raw_os_error() == Some(ERROR_OPERATION_ABORTED as i32) => {
            Ok(started.elapsed())
        }
        Err(error) => Err(error),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "False-filter cancellation completed without aborted status",
        )),
    }
}
#[cfg(test)]
mod cancellationChecks {
    use super::*;
    #[test]
    #[ignore = "Explicit trusted DLL, installed driver and authorized Windows caller only"]
    fn nativeFalseFilterCancellationAcknowledgesCompletion() {
        assert_eq!(
            std::env::var("unifinetDivertProbe").as_deref(),
            Ok("approved")
        );
        let path =
            std::env::var_os("unifinetTrustedDivertDll").expect("explicit trusted DLL required");
        probeCancellation(Path::new(&path), 10).unwrap();
    }
}
