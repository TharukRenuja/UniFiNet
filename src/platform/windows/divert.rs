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
    #[allow(dead_code)]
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
