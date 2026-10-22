//! Explicit provider DNS changes; host owns authorization and writer coordination.
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    io,
    net::IpAddr,
    time::{Duration, Instant},
};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct resolvedDnsRequest {
    pub interfaceIndex: u32,
    pub servers: Vec<IpAddr>,
}
/// Runtime provider acknowledgement only, not effective resolver policy or persistence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct resolvedDnsReceipt {
    pub requested: resolvedDnsRequest,
}
pub(crate) fn validate(request: &resolvedDnsRequest) -> io::Result<()> {
    if request.interfaceIndex == 0
        || request.interfaceIndex > i32::MAX as u32
        || request.servers.is_empty()
        || request.servers.len() > 64
        || request.servers.iter().any(|value| {
            value.is_unspecified()
                || value.is_multicast()
                || *value == IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid resolved DNS request",
        ));
    }
    Ok(())
}
/// Replace this link's systemd-resolved runtime DNS server list. Native authorization applies.
/// No domains/default-route/DNSSEC/TLS settings or resolver files are changed explicitly.
/// Empty lists/reset are deliberately separate from replacement. Other managers may overwrite
/// this list. No automatic elevation, activation, retry or rollback. Cooperative deadline:
/// a failed or late submission may have applied; inspect networkChangeError, never retry blindly.
/// Addresses are sensitive when formatted with Debug. Linux only; other platforms Unsupported.
pub fn setResolvedDnsServers(
    timeout: Duration,
    request: &resolvedDnsRequest,
) -> io::Result<resolvedDnsReceipt> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Invalid DNS deadline"))?;
    validate(request)?;
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::dnsChanges::setServers(deadline, request)?;
        return Ok(resolvedDnsReceipt {
            requested: request.clone(),
        });
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "systemd-resolved target unavailable",
        ))
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn invalidRequestsNeverSubmit() {
        let mut request = resolvedDnsRequest {
            interfaceIndex: 1,
            servers: vec!["192.0.2.53".parse().unwrap()],
        };
        validate(&request).unwrap();
        assert!(setResolvedDnsServers(Duration::ZERO, &request).is_err());
        for value in ["0.0.0.0", "::", "224.0.0.1", "ff02::1", "255.255.255.255"] {
            request.servers = vec![value.parse().unwrap()];
            assert!(validate(&request).is_err());
        }
        request.servers.clear();
        assert!(validate(&request).is_err());
        request.servers = vec!["192.0.2.53".parse().unwrap(); 65];
        assert!(validate(&request).is_err());
        request.servers.truncate(1);
        request.interfaceIndex = 0;
        assert!(validate(&request).is_err());
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum windowsDnsFamily {
    ipv4,
    ipv6,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct windowsDnsRequest {
    pub interfaceLuid: u64,
    pub family: windowsDnsFamily,
    pub servers: Vec<IpAddr>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct windowsDnsReceipt {
    pub requested: windowsDnsRequest,
}
pub(crate) fn validateWindows(request: &windowsDnsRequest) -> io::Result<()> {
    if request.interfaceLuid == 0
        || request.servers.is_empty()
        || request.servers.len() > 64
        || request.servers.iter().any(|value| {
            value.is_unspecified()
                || value.is_multicast()
                || *value == IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
                || value.is_ipv4() != (request.family == windowsDnsFamily::ipv4)
                || matches!(value,IpAddr::V6(value) if value.is_unicast_link_local())
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid Windows DNS request",
        ));
    }
    Ok(())
}
/// Replace static adapter DNS servers for one explicit native family. Persistence and
/// effective resolver policy are native behavior, not the Linux runtime-only contract.
/// No reset/DHCP/profile/domain edits, elevation, retries or rollback. Synchronous native
/// calls cannot be cancelled; late acknowledgement is retained in networkChangeError.
pub fn setWindowsDnsServers(
    timeout: Duration,
    request: &windowsDnsRequest,
) -> io::Result<windowsDnsReceipt> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Invalid DNS deadline"))?;
    validateWindows(request)?;
    #[cfg(windows)]
    {
        crate::platform::windows::dnsChanges::setServers(deadline, request)?;
        return Ok(windowsDnsReceipt {
            requested: request.clone(),
        });
    }
    #[cfg(not(windows))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows DNS provider unavailable",
        ))
    }
}
#[cfg(test)]
mod windowsChecks {
    use super::*;
    #[test]
    fn familyAndScopeValidation() {
        let mut request = windowsDnsRequest {
            interfaceLuid: 1,
            family: windowsDnsFamily::ipv4,
            servers: vec!["192.0.2.53".parse().unwrap()],
        };
        validateWindows(&request).unwrap();
        request.family = windowsDnsFamily::ipv6;
        assert!(validateWindows(&request).is_err());
        request.servers = vec!["fe80::53".parse().unwrap()];
        assert!(validateWindows(&request).is_err());
        request.servers = vec!["2001:db8::53".parse().unwrap()];
        validateWindows(&request).unwrap();
    }
}

/// Native macOS preference transaction evidence, retained on partial or late failure.
/// Commit means persistent storage changed; apply means notification was acknowledged,
/// not that every resolver consumer has adopted the configuration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct macosDnsProgress {
    pub submissionAttempted: bool,
    pub preferencesCommitted: bool,
    pub applyAcknowledged: bool,
    pub cleanupFailed: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct macosDnsChangeError {
    pub progress: macosDnsProgress,
    pub nativeCode: Option<i32>,
}
impl std::fmt::Display for macosDnsChangeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Native DNS preferences transaction failed or exceeded its deadline")
    }
}
impl std::error::Error for macosDnsChangeError {}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn finishMacosDns(
    deadline: Instant,
    result: io::Result<()>,
    progress: macosDnsProgress,
    nativeCode: Option<i32>,
) -> io::Result<macosDnsProgress> {
    let expired = Instant::now() >= deadline;
    if result.is_ok() && !expired && !progress.cleanupFailed {
        return Ok(progress);
    }
    let kind = if expired {
        io::ErrorKind::TimedOut
    } else {
        result
            .as_ref()
            .err()
            .map_or(io::ErrorKind::Other, io::Error::kind)
    };
    Err(io::Error::new(
        kind,
        macosDnsChangeError {
            progress,
            nativeCode,
        },
    ))
}
#[cfg(test)]
mod macosProgressChecks {
    use super::*;
    #[test]
    fn failuresRetainDurableAndCleanupEffects() {
        let future = Instant::now() + Duration::from_secs(5);
        for progress in [
            macosDnsProgress::default(),
            macosDnsProgress {
                submissionAttempted: true,
                ..Default::default()
            },
            macosDnsProgress {
                submissionAttempted: true,
                preferencesCommitted: true,
                ..Default::default()
            },
            macosDnsProgress {
                submissionAttempted: true,
                preferencesCommitted: true,
                applyAcknowledged: true,
                cleanupFailed: true,
            },
        ] {
            let error = finishMacosDns(
                future,
                Err(io::Error::other("private framework text")),
                progress,
                Some(1003),
            )
            .unwrap_err();
            let detail = error
                .get_ref()
                .unwrap()
                .downcast_ref::<macosDnsChangeError>()
                .unwrap();
            assert_eq!(detail.progress, progress);
            assert_eq!(detail.nativeCode, Some(1003));
            assert!(!format!("{error:?}").contains("private framework text"));
        }
        let progress = macosDnsProgress {
            submissionAttempted: true,
            preferencesCommitted: true,
            applyAcknowledged: true,
            cleanupFailed: false,
        };
        let error = finishMacosDns(Instant::now(), Ok(()), progress, None).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            error
                .get_ref()
                .unwrap()
                .downcast_ref::<macosDnsChangeError>()
                .unwrap()
                .progress,
            progress
        );
        assert_eq!(
            finishMacosDns(future, Ok(()), progress, None).unwrap(),
            progress
        );
        let cleanup = macosDnsProgress {
            cleanupFailed: true,
            ..progress
        };
        assert!(finishMacosDns(future, Ok(()), cleanup, None).is_err());
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct macosDnsRequest {
    pub serviceId: String,
    pub servers: Vec<IpAddr>,
}
/// Persist DNS ServerAddresses for an existing service and request active application.
/// Native calls are synchronous; partial commit/apply/cleanup effects are preserved on errors.
/// No protocol creation, elevation, retry, automatic rollback or inferred effective DNS policy.
pub fn setMacosDnsServers(
    timeout: Duration,
    request: &macosDnsRequest,
) -> io::Result<macosDnsProgress> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Invalid DNS deadline"))?;
    if request.serviceId.is_empty()
        || request.serviceId.len() > 256
        || request
            .serviceId
            .bytes()
            .any(|value| value == 0 || value == b'/')
        || request.servers.is_empty()
        || request.servers.len() > 64
        || request.servers.iter().any(|value| {
            value.is_unspecified()
                || value.is_multicast()
                || *value == IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
                || matches!(value,IpAddr::V6(value) if value.is_unicast_link_local())
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid macOS DNS request",
        ));
    }
    #[cfg(target_os = "macos")]
    {
        return crate::platform::macos::dnsChanges::setServers(deadline, request);
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "macOS DNS preferences unavailable",
        ))
    }
}

#[cfg(test)]
mod macosValidationChecks {
    use super::*;
    #[test]
    fn invalidServiceAndScopeNeverSubmit() {
        for serviceId in ["", "bad/service", "bad\0service"] {
            let request = macosDnsRequest {
                serviceId: serviceId.into(),
                servers: vec!["192.0.2.53".parse().unwrap()],
            };
            assert_eq!(
                setMacosDnsServers(Duration::from_secs(1), &request)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        let request = macosDnsRequest {
            serviceId: "test-service".into(),
            servers: vec!["fe80::53".parse().unwrap()],
        };
        assert_eq!(
            setMacosDnsServers(Duration::from_secs(1), &request)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            setMacosDnsServers(Duration::ZERO, &request)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
