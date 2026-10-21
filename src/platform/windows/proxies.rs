//! WinHTTP current-user configuration; no PAC execution or identity changes.
#![allow(non_snake_case, non_camel_case_types)]
use std::io;
// SAFETY: caller supplies a native NUL-terminated allocation, or a test allocation of
// at least 32768 units when testing a missing terminator. Native memory remains owned.
unsafe fn readUnits(pointer: *const u16) -> io::Result<Option<Vec<u16>>> {
    if pointer.is_null() {
        return Ok(None);
    }
    let mut units = Vec::new();
    for index in 0..32768 {
        let unit = unsafe { pointer.add(index).read() };
        if unit == 0 {
            return Ok(Some(units));
        }
        units.push(unit);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "Native proxy string exceeds UTF-16 limit",
    ))
}
#[cfg(windows)]
mod native {
    use super::*;
    use crate::system::{proxies::nativeProxyConfiguration, timeout::remaining};
    use std::{ffi::OsString, os::windows::ffi::OsStringExt, time::Instant};
    use windows_sys::Win32::{
        Foundation::GlobalFree,
        Networking::WinHttp::{
            WINHTTP_CURRENT_USER_IE_PROXY_CONFIG, WinHttpGetIEProxyConfigForCurrentUser,
        },
    };
    struct ownedConfiguration(WINHTTP_CURRENT_USER_IE_PROXY_CONFIG);
    impl Drop for ownedConfiguration {
        fn drop(&mut self) {
            for pointer in [
                self.0.lpszProxy,
                self.0.lpszProxyBypass,
                self.0.lpszAutoConfigUrl,
            ] {
                if !pointer.is_null() {
                    unsafe {
                        GlobalFree(pointer.cast());
                    }
                }
            }
        }
    }
    pub(crate) fn readProxyConfiguration(
        deadline: Instant,
    ) -> io::Result<nativeProxyConfiguration> {
        remaining(deadline)?;
        let mut config = ownedConfiguration(WINHTTP_CURRENT_USER_IE_PROXY_CONFIG::default());
        if unsafe { WinHttpGetIEProxyConfigForCurrentUser(&mut config.0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        remaining(deadline)?;
        let copy = |pointer| {
            unsafe { readUnits(pointer) }
                .map(|value| value.map(|units| OsString::from_wide(&units)))
        };
        let result = nativeProxyConfiguration::windowsCurrentUser {
            autoDetect: config.0.fAutoDetect != 0,
            nativeProxyList: copy(config.0.lpszProxy)?,
            nativeBypassList: copy(config.0.lpszProxyBypass)?,
            autoConfigUrl: copy(config.0.lpszAutoConfigUrl)?,
        };
        remaining(deadline)?;
        Ok(result)
    }
}
#[cfg(windows)]
pub(crate) use native::readProxyConfiguration;
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nativeProxyStringBoundsNullAndRawUnits() {
        assert_eq!(unsafe { readUnits(std::ptr::null()) }.unwrap(), None);
        for units in [vec![0], vec![0xd800, 65, 0]] {
            assert_eq!(
                unsafe { readUnits(units.as_ptr()) }.unwrap(),
                Some(units[..units.len() - 1].to_vec())
            );
        }
        let mut units = vec![65; 32768];
        assert_eq!(
            unsafe { readUnits(units.as_ptr()) }.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        units[32767] = 0;
        assert_eq!(
            unsafe { readUnits(units.as_ptr()) }.unwrap().unwrap().len(),
            32767
        );
    }
}
