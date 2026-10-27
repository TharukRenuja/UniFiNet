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

#[cfg(feature = "proxyResolve")]
fn timeoutMillis(value: std::time::Duration) -> i32 {
    value
        .as_nanos()
        .div_ceil(1_000_000)
        .clamp(1, i32::MAX as u128) as i32
}
#[cfg(feature = "proxyResolve")]
fn optionsForPac(
    pac: *const u16,
) -> windows_sys::Win32::Networking::WinHttp::WINHTTP_AUTOPROXY_OPTIONS {
    use windows_sys::Win32::Networking::WinHttp::*;
    let mut options = WINHTTP_AUTOPROXY_OPTIONS::default();
    options.dwFlags = WINHTTP_AUTOPROXY_CONFIG_URL | WINHTTP_AUTOPROXY_NO_DIRECTACCESS;
    options.lpszAutoConfigUrl = pac;
    options
}
#[cfg(all(windows, feature = "proxyResolve"))]
mod pac {
    use super::*;
    use crate::system::{proxies::windowsPacResolution, timeout::remaining};
    use std::{
        ffi::{OsString, c_void},
        os::windows::ffi::OsStringExt,
        ptr,
        time::Instant,
    };
    use windows_sys::Win32::{Foundation::GlobalFree, Networking::WinHttp::*};
    struct session(*mut c_void);
    impl session {
        fn close(mut self) -> io::Result<()> {
            let handle = std::mem::replace(&mut self.0, ptr::null_mut());
            if unsafe { WinHttpCloseHandle(handle) } == 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }
    }
    impl Drop for session {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    WinHttpCloseHandle(self.0);
                }
            }
        }
    }
    struct ownedResult(WINHTTP_PROXY_INFO);
    impl Drop for ownedResult {
        fn drop(&mut self) {
            for pointer in [self.0.lpszProxy, self.0.lpszProxyBypass] {
                if !pointer.is_null() {
                    unsafe {
                        GlobalFree(pointer.cast());
                    }
                }
            }
        }
    }
    pub(crate) fn resolvePac(
        uri: &str,
        pacUri: &str,
        deadline: Instant,
    ) -> io::Result<windowsPacResolution> {
        remaining(deadline)?;
        let agent = "unifinet".encode_utf16().chain(Some(0)).collect::<Vec<_>>();
        let target = uri.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
        let pac = pacUri.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
        let handle = unsafe {
            WinHttpOpen(
                agent.as_ptr(),
                WINHTTP_ACCESS_TYPE_NO_PROXY,
                ptr::null(),
                ptr::null(),
                0,
            )
        };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let nativeSession = session(handle);
        let millis = timeoutMillis(remaining(deadline)?);
        if unsafe { WinHttpSetTimeouts(handle, millis, millis, millis, millis) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut options = optionsForPac(pac.as_ptr());
        let mut info = WINHTTP_PROXY_INFO::default();
        remaining(deadline)?;
        if unsafe { WinHttpGetProxyForUrl(handle, target.as_ptr(), &mut options, &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // Successful native output transfers ownership; failed-call outputs are not consumed.
        let info = ownedResult(info);
        remaining(deadline)?;
        let copy = |pointer| {
            unsafe { readUnits(pointer) }
                .map(|value| value.map(|units| OsString::from_wide(&units)))
        };
        let result = windowsPacResolution {
            nativeAccessType: info.0.dwAccessType,
            nativeProxyList: copy(info.0.lpszProxy)?,
            nativeBypassList: copy(info.0.lpszProxyBypass)?,
        };
        remaining(deadline)?;
        nativeSession.close()?;
        remaining(deadline)?;
        Ok(result)
    }
}
#[cfg(all(windows, feature = "proxyResolve"))]
pub(crate) use pac::resolvePac;
#[cfg(all(test, feature = "proxyResolve"))]
mod pacChecks {
    use super::*;
    #[test]
    fn explicitOptionsNeverEnableDiscoveryOrCredentialLogon() {
        use windows_sys::Win32::Networking::WinHttp::*;
        let url = [65u16, 0];
        let options = optionsForPac(url.as_ptr());
        assert_eq!(
            options.dwFlags,
            WINHTTP_AUTOPROXY_CONFIG_URL | WINHTTP_AUTOPROXY_NO_DIRECTACCESS
        );
        assert_eq!(options.dwAutoDetectFlags, 0);
        assert_eq!(options.fAutoLogonIfChallenged, 0);
        assert!(options.lpvReserved.is_null());
        assert_eq!(options.dwReserved, 0);
        assert_eq!(options.lpszAutoConfigUrl, url.as_ptr());
    }
    #[test]
    fn sessionTimeoutsRoundUpClampAndNeverBecomeInfinite() {
        use std::time::Duration;
        assert_eq!(timeoutMillis(Duration::from_nanos(1)), 1);
        assert_eq!(timeoutMillis(Duration::from_millis(1)), 1);
        assert_eq!(timeoutMillis(Duration::from_nanos(1_000_001)), 2);
        assert_eq!(timeoutMillis(Duration::MAX), i32::MAX);
    }
}
