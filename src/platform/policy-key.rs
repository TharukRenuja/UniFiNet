//! Current-user Windows DPAPI. Native buffers are wiped before LocalFree.
#![allow(non_snake_case, non_camel_case_types)]
use std::{io, ptr};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    },
};
use zeroize::{Zeroize, Zeroizing};

struct nativeBlob(CRYPT_INTEGER_BLOB);
impl Drop for nativeBlob {
    fn drop(&mut self) {
        if !self.0.pbData.is_null() {
            unsafe {
                std::slice::from_raw_parts_mut(self.0.pbData, self.0.cbData as usize).zeroize();
                LocalFree(self.0.pbData.cast());
            }
        }
    }
}
fn input(bytes: &[u8]) -> io::Result<CRYPT_INTEGER_BLOB> {
    Ok(CRYPT_INTEGER_BLOB {
        cbData: bytes.len().try_into().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Native policy key input exceeds DWORD",
            )
        })?,
        pbData: bytes.as_ptr().cast_mut(),
    })
}
fn transform(bytes: &[u8], binding: &[u8], protecting: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    let data = input(bytes)?;
    let entropy = input(binding)?;
    let mut output = nativeBlob(CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    });
    let success = unsafe {
        if protecting {
            CryptProtectData(
                &data,
                ptr::null(),
                &entropy,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output.0,
            )
        } else {
            CryptUnprotectData(
                &data,
                ptr::null_mut(),
                &entropy,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output.0,
            )
        }
    };
    if success == 0 {
        return Err(io::Error::last_os_error());
    }
    if output.0.cbData == 0 || output.0.cbData > 65531 || output.0.pbData.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid native policy key output",
        ));
    }
    let bytes = unsafe { std::slice::from_raw_parts(output.0.pbData, output.0.cbData as usize) };
    Ok(Zeroizing::new(bytes.to_vec()))
}
pub(crate) fn protect(bytes: &[u8], binding: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    transform(bytes, binding, true)
}
pub(crate) fn unprotect(bytes: &[u8], binding: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    transform(bytes, binding, false)
}
