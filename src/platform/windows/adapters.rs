//! Shared bounded Windows adapter allocation and checked native field reads.
#![allow(non_snake_case)]
use std::{
    io,
    mem::{MaybeUninit, size_of},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, ERROR_SUCCESS},
    NetworkManagement::IpHelper::GetAdaptersAddresses,
    Networking::WinSock::AF_UNSPEC,
};
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
// T must be a Windows ABI record (or integer) valid for initialized arbitrary bits.
pub(super) unsafe fn readNative<T: Copy>(
    buffer: &[MaybeUninit<u64>],
    pointer: *const T,
) -> io::Result<T> {
    let start = buffer.as_ptr() as usize;
    let end = start
        .checked_add(std::mem::size_of_val(buffer))
        .ok_or_else(|| invalid("Native buffer overflow"))?;
    let address = pointer as usize;
    if address < start
        || address
            .checked_add(size_of::<T>())
            .is_none_or(|last| last > end)
    {
        return Err(invalid("Native adapter pointer outside its allocation"));
    }
    // Bounds checked above; all callers use only integer/pointer Windows ABI fields.
    Ok(unsafe { pointer.read_unaligned() })
}
pub(super) fn readAdapterId(buffer: &[MaybeUninit<u64>], pointer: *const u8) -> io::Result<String> {
    if pointer.is_null() {
        return Err(invalid("Missing native adapter identifier"));
    }
    let mut bytes = Vec::new();
    for index in 0..256 {
        let byte = unsafe { readNative(buffer, pointer.wrapping_add(index))? };
        if byte == 0 {
            if bytes.is_empty() {
                return Err(invalid("Empty native adapter identifier"));
            }
            return String::from_utf8(bytes)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error));
        }
        bytes.push(byte);
    }
    Err(invalid("Native adapter identifier exceeds limit"))
}
pub(super) fn readWideString(
    buffer: &[MaybeUninit<u64>],
    pointer: *const u16,
) -> io::Result<String> {
    if pointer.is_null() {
        return Ok(String::new());
    }
    let mut units = Vec::new();
    for index in 0..256 {
        let unit = unsafe { readNative(buffer, pointer.wrapping_add(index))? };
        if unit == 0 {
            return String::from_utf16(&units)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error));
        }
        units.push(unit);
    }
    Err(invalid("Native adapter string exceeds limit"))
}

pub(super) fn getAdapters(flags: u32) -> io::Result<Option<Vec<MaybeUninit<u64>>>> {
    let mut required = 16 * 1024u32;
    for _ in 0..3 {
        if required == 0 || required as usize > 1024 * 1024 {
            return Err(invalid("Native adapter buffer exceeds limit"));
        }
        let mut buffer =
            vec![MaybeUninit::<u64>::zeroed(); (required as usize).div_ceil(size_of::<u64>())];
        let status = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                ptr::null(),
                buffer.as_mut_ptr().cast(),
                &mut required,
            )
        };
        match status {
            ERROR_SUCCESS => return Ok(Some(buffer)),
            ERROR_NO_DATA => return Ok(None),
            ERROR_BUFFER_OVERFLOW => continue,
            code => return Err(io::Error::from_raw_os_error(code as i32)),
        }
    }
    Err(io::Error::from_raw_os_error(ERROR_BUFFER_OVERFLOW as i32))
}
