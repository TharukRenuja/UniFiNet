//! Shared bounded macOS routing sysctl buffer and message framing.
#![allow(non_snake_case)]
use std::io;
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
pub(crate) fn messageHeader(bytes: &[u8]) -> io::Result<(usize, u8)> {
    if bytes.len() < 4 {
        return Err(invalid("Truncated native routing header"));
    }
    let length = usize::from(u16::from_ne_bytes([bytes[0], bytes[1]]));
    if bytes[2] != 5 || length < 4 || length > bytes.len() {
        return Err(invalid("Invalid native routing message"));
    }
    Ok((length, bytes[3]))
}
#[cfg(all(
    target_os = "macos",
    any(
        feature = "counterInfo",
        feature = "neighborInfo",
        feature = "routeInfo",
        feature = "linkInfo"
    )
))]
pub(crate) fn readRouting(mut mib: [i32; 6], deadline: std::time::Instant) -> io::Result<Vec<u8>> {
    use crate::system::timeout::remaining;
    for _ in 0..3 {
        remaining(deadline)?;
        let mut length = 0;
        if unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                6,
                std::ptr::null_mut(),
                &mut length,
                std::ptr::null_mut(),
                0,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        remaining(deadline)?;
        if length > 16 * 1024 * 1024 {
            return Err(invalid("Native routing buffer exceeds resource bound"));
        }
        if length == 0 {
            return Ok(Vec::new());
        }
        let mut bytes = vec![0u8; length];
        if unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                6,
                bytes.as_mut_ptr().cast(),
                &mut length,
                std::ptr::null_mut(),
                0,
            )
        } != 0
        {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENOMEM) {
                continue;
            }
            return Err(error);
        }
        remaining(deadline)?;
        if length > bytes.len() {
            return Err(invalid("Native routing buffer size mismatch"));
        }
        bytes.truncate(length);
        return Ok(bytes);
    }
    Err(io::Error::from_raw_os_error(libc::ENOMEM))
}



#[cfg(any(feature = "neighborInfo", feature = "routeInfo", feature = "topology"))]
pub(crate) fn addresses(mut bytes: &[u8], mask: u32) -> io::Result<[Option<&[u8]>; 32]> {
    let mut fields = [None; 32];
    for (index, field) in fields.iter_mut().enumerate() {
        if mask & (1 << index) == 0 {
            continue;
        }
        let size = *bytes
            .first()
            .ok_or_else(|| invalid("Missing native sockaddr"))? as usize;
        if size == 1 {
            return Err(invalid("Invalid native sockaddr length"));
        }
        let padded = if size == 0 { 4 } else { (size + 3) & !3 };
        if padded > bytes.len() {
            return Err(invalid("Truncated native sockaddr"));
        }
        *field = Some(&bytes[..size]);
        bytes = &bytes[padded..];
    }
    if !bytes.is_empty() {
        return Err(invalid("Unaccounted native routing payload"));
    }
    Ok(fields)
}

#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn messageFramingRejectsInvalidLengthsAndVersions() {
        let mut bytes = vec![0; 12];
        bytes[..2].copy_from_slice(&12u16.to_ne_bytes());
        bytes[2] = 5;
        bytes[3] = 4;
        assert_eq!(messageHeader(&bytes).unwrap(), (12, 4));
        for length in [0u16, 3, 13] {
            bytes[..2].copy_from_slice(&length.to_ne_bytes());
            assert!(messageHeader(&bytes).is_err());
        }
        bytes[..2].copy_from_slice(&12u16.to_ne_bytes());
        bytes[2] = 4;
        assert!(messageHeader(&bytes).is_err());
        assert!(messageHeader(&[1, 2, 3]).is_err());
    }
}
