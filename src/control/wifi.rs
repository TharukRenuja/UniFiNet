//! Explicit native connection requests; submission does not establish connectivity.
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    io,
    time::{Duration, Instant},
};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct networkManagerProfileRequest {
    pub nativeOwner: String,
    pub profilePath: String,
    pub devicePath: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct networkManagerProfileReceipt {
    pub nativeOwner: String,
    pub activeConnectionPath: String,
}
pub(crate) fn numbered(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix).is_some_and(|value| {
        !value.is_empty() && value.len() <= 20 && value.bytes().all(|value| value.is_ascii_digit())
    })
}
pub(crate) fn validate(request: &networkManagerProfileRequest) -> io::Result<()> {
    let owner = request.nativeOwner.strip_prefix(':').is_some_and(|value| {
        value.len() <= 128
            && value.split('.').count() >= 2
            && value
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|value| value.is_ascii_digit()))
    });
    if !owner
        || !numbered(
            &request.profilePath,
            "/org/freedesktop/NetworkManager/Settings/",
        )
        || !numbered(
            &request.devicePath,
            "/org/freedesktop/NetworkManager/Devices/",
        )
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid explicit NetworkManager target",
        ));
    }
    Ok(())
}
/// Activate an explicit saved profile/device, allowing native agents to supply secrets.
/// No profile creation, secret read or implicit persistence. This may replace an existing
/// active connection. Receipt is native request acknowledgement, not Wi-Fi/IP readiness.
/// No automatic disconnect, elevation, retry or rollback. Deadline cannot retract submission.
/// Native profile type/security validation remains provider policy. Debug exposes object paths.
pub fn activateNetworkManagerProfile(
    timeout: Duration,
    request: &networkManagerProfileRequest,
) -> io::Result<networkManagerProfileReceipt> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "Invalid activation deadline")
        })?;
    validate(request)?;
    #[cfg(target_os = "linux")]
    {
        return crate::platform::linux::wifiChanges::activate(deadline, request);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "NetworkManager activation unavailable",
        ))
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn explicitTargetValidation() {
        let request = networkManagerProfileRequest {
            nativeOwner: ":1.27".into(),
            profilePath: "/org/freedesktop/NetworkManager/Settings/1".into(),
            devicePath: "/org/freedesktop/NetworkManager/Devices/7".into(),
        };
        validate(&request).unwrap();
        for path in [
            "/",
            "/org/freedesktop/NetworkManager/Settings/",
            "/org/freedesktop/NetworkManager/Settings/../7",
        ] {
            assert!(
                validate(&networkManagerProfileRequest {
                    profilePath: path.into(),
                    ..request.clone()
                })
                .is_err()
            );
        }
        assert!(
            validate(&networkManagerProfileRequest {
                nativeOwner: "org.freedesktop.NetworkManager".into(),
                ..request
            })
            .is_err()
        );
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct windowsProfileRequest {
    pub nativeInterfaceGuid: String,
    pub profileName: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct windowsProfileReceipt {
    pub nativeInterfaceGuid: String,
}
pub(crate) fn validateWindows(request: &windowsProfileRequest) -> io::Result<()> {
    let guid = &request.nativeInterfaceGuid;
    if guid.len() != 36
        || guid.bytes().enumerate().any(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte != b'-'
            } else {
                !byte.is_ascii_hexdigit()
            }
        })
        || request.profileName.is_empty()
        || request.profileName.encode_utf16().count() > 255
        || request.profileName.contains('\0')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid explicit Windows profile target",
        ));
    }
    Ok(())
}
/// Submit an existing native WLAN profile. Acknowledgement is not connection completion.
/// Native profile permissions apply; no XML/credential read, profile creation or retry.
/// Deadline cannot cancel a native request. This can replace an active connection.
pub fn connectWindowsProfile(
    timeout: Duration,
    request: &windowsProfileRequest,
) -> io::Result<windowsProfileReceipt> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "Invalid connection deadline")
        })?;
    validateWindows(request)?;
    #[cfg(windows)]
    {
        return crate::platform::windows::wifi::connectProfile(deadline, request);
    }
    #[cfg(not(windows))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows WLAN connection unavailable",
        ))
    }
}
#[cfg(test)]
mod windowsChecks {
    use super::*;
    #[test]
    fn rejectsMalformedNativeProfile() {
        let request = windowsProfileRequest {
            nativeInterfaceGuid: "00000000-0000-0000-0000-000000000001".into(),
            profileName: "test".into(),
        };
        validateWindows(&request).unwrap();
        for name in ["".into(), "bad\0profile".into(), "x".repeat(256)] {
            assert!(
                validateWindows(&windowsProfileRequest {
                    profileName: name,
                    ..request.clone()
                })
                .is_err()
            );
        }
    }
}
