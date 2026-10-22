//! Async worker dispatch refuses thread-local impersonation rather than losing identity.
#![allow(non_snake_case)]
use crate::system::wifi::wifiScanDispatchError;
use std::io;
fn tokenStatus(opened: bool, error: u32) -> io::Result<()> {
    if opened {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            wifiScanDispatchError::impersonatedThread,
        ));
    }
    if error == windows_sys::Win32::Foundation::ERROR_NO_TOKEN {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            wifiScanDispatchError::threadIdentityQueryFailed {
                nativeOsError: error as i32,
            },
        ))
    }
}
#[cfg(windows)]
pub(crate) fn requireProcessThreadIdentity() -> io::Result<()> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, GetLastError},
        Security::TOKEN_QUERY,
        System::Threading::{GetCurrentThread, OpenThreadToken},
    };
    let mut token = std::ptr::null_mut();
    let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 0, &mut token) };
    if opened == 0 {
        return tokenStatus(false, unsafe { GetLastError() });
    }
    if unsafe { CloseHandle(token) } == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            wifiScanDispatchError::threadIdentityQueryFailed {
                nativeOsError: unsafe { GetLastError() } as i32,
            },
        ));
    }
    tokenStatus(true, 0)
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn onlyMissingThreadTokenAllowsAsyncProcessScope() {
        assert!(tokenStatus(false, windows_sys::Win32::Foundation::ERROR_NO_TOKEN).is_ok());
        assert_eq!(
            tokenStatus(true, 0).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        for code in [0, 5, 1347] {
            let error = tokenStatus(false, code).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(
                error
                    .get_ref()
                    .unwrap()
                    .downcast_ref::<wifiScanDispatchError>(),
                Some(&wifiScanDispatchError::threadIdentityQueryFailed {
                    nativeOsError: code as i32
                })
            );
        }
    }
    #[cfg(windows)]
    #[test]
    #[ignore = "explicit Windows self-impersonation/refusal/revert probe; no RF scan"]
    fn nativeWindowsScanIdentityGuard() {
        use windows_sys::Win32::Security::{ImpersonateSelf, RevertToSelf, SecurityImpersonation};
        requireProcessThreadIdentity().unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        assert_ne!(unsafe { ImpersonateSelf(SecurityImpersonation) }, 0);
        let result = requireProcessThreadIdentity();
        let dispatched = runtime.block_on(crate::system::wifi::requestWifiScanAndWait(
            std::time::Duration::from_secs(1),
            &crate::system::wifi::wifiScanTarget::windowsNative {
                nativeInterfaceGuid: "01234567-89ab-cdef-0123-456789abcdef".into(),
            },
        ));
        let reverted = unsafe { RevertToSelf() };
        assert_ne!(reverted, 0, "failed to restore native self identity");
        let error = result.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            error
                .get_ref()
                .unwrap()
                .downcast_ref::<wifiScanDispatchError>(),
            Some(&wifiScanDispatchError::impersonatedThread)
        );
        let dispatched = dispatched.unwrap_err();
        assert_eq!(
            dispatched
                .get_ref()
                .unwrap()
                .downcast_ref::<wifiScanDispatchError>(),
            Some(&wifiScanDispatchError::impersonatedThread)
        );
        requireProcessThreadIdentity().unwrap();
    }
}
