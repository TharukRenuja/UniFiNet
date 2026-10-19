//! Native IPv6 embedding mode shared by macOS readers.
#![allow(non_snake_case)]
#[cfg(target_os = "macos")]
use std::io;
#[cfg(target_os = "macos")]
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
pub(crate) fn scoped(bytes: &[u8; 16]) -> bool {
    (bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80)
        || (bytes[0] == 0xff && [1, 2].contains(&(bytes[1] & 0xf)))
}
#[cfg(target_os = "macos")]
pub(crate) fn scopeMode() -> io::Result<bool> {
    let mut value = 0i32;
    let mut size = std::mem::size_of::<i32>();
    if unsafe {
        libc::sysctlbyname(
            c"net.inet6.ip6.in6_embedded_scope".as_ptr(),
            (&mut value as *mut i32).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if size != std::mem::size_of::<i32>() || ![0, 1].contains(&value) {
        return Err(invalid("Invalid native IPv6 scope mode"));
    }
    Ok(value == 1)
}
