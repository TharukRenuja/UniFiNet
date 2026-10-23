//! Native path-derived WFP application identity, not a signer/hash/process lifetime.
#![allow(non_snake_case, non_camel_case_types)]
use std::{io, os::windows::ffi::OsStrExt, path::Path, ptr};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_BYTE_BLOB, FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
};
pub struct windowsApplicationIdentity {
    pub(crate) bytes: Vec<u8>,
}
impl std::fmt::Debug for windowsApplicationIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("windowsApplicationIdentity")
            .field("nativeBytes", &self.bytes.len())
            .finish()
    }
}
struct nativeBlob(*mut FWP_BYTE_BLOB);
impl Drop for nativeBlob {
    fn drop(&mut self) {
        unsafe {
            FwpmFreeMemory0((&mut self.0 as *mut *mut FWP_BYTE_BLOB).cast());
        }
    }
}
/// Resolve a native WFP path identity. No filter is installed.
/// Requires an absolute path;does not pin file contents,check signer or prevent path replacement.
/// Returned identity and path may be sensitive;Debug excludes the native bytes.
pub fn resolveWindowsApplication(path: &Path) -> io::Result<windowsApplicationIdentity> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Absolute application path required",
        ));
    }
    let mut text = path.as_os_str().encode_wide().collect::<Vec<_>>();
    if text.is_empty() || text.len() > 32766 || text.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid application path",
        ));
    }
    text.push(0);
    let mut pointer = ptr::null_mut();
    let status = unsafe { FwpmGetAppIdFromFileName0(text.as_ptr(), &mut pointer) };
    let native = if pointer.is_null() {
        None
    } else {
        Some(nativeBlob(pointer))
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let native = native.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Missing native application identity",
        )
    })?;
    let row = unsafe { &*native.0 };
    if row.size == 0 || row.size > 65536 || row.data.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid native application identity size",
        ));
    }
    let bytes = unsafe { std::slice::from_raw_parts(row.data, row.size as usize) }.to_vec();
    Ok(windowsApplicationIdentity { bytes })
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn identityDebugExcludesPathBytes() {
        let value = windowsApplicationIdentity {
            bytes: b"private-path".to_vec(),
        };
        assert!(!format!("{value:?}").contains("private-path"));
        assert_eq!(
            resolveWindowsApplication(Path::new("relative.exe"))
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
