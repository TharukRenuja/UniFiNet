//! Explicit provider control; inventory is evidence, not ownership or authorization.
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    io,
    time::{Duration, Instant},
};
#[derive(Clone, PartialEq, Eq)]
pub struct networkManagerVpnTarget {
    pub nativeOwner: String,
    pub activeConnectionPath: String,
}
impl std::fmt::Debug for networkManagerVpnTarget {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("networkManagerVpnTarget")
            .finish_non_exhaustive()
    }
}
pub(crate) fn validate(target: &networkManagerVpnTarget) -> io::Result<()> {
    if !super::manager::validOwner(&target.nativeOwner)
        || !super::manager::numbered(
            &target.activeConnectionPath,
            "/org/freedesktop/NetworkManager/ActiveConnection/",
        )
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid pinned VPN target",
        ));
    }
    Ok(())
}
/// Request deactivation of one explicit NetworkManager VPN/WireGuard active object.
/// Requires a complete bounded current inventory with the same unique provider owner.
/// Native grants remain required; no elevation, secrets, profile deletion, retry or rollback.
/// Can remove VPN routes and interrupt traffic. Acknowledgement is not completed teardown,
/// restored routing or leak protection. Concurrent manager changes can race preflight.
/// A timeout cannot retract a submitted request; networkChangeError retains submission phase.
pub fn deactivateNetworkManagerVpn(
    timeout: Duration,
    target: &networkManagerVpnTarget,
) -> io::Result<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "Invalid VPN control deadline")
        })?;
    validate(target)?;
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::vpn::deactivate(deadline, target)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "NetworkManager VPN control unavailable",
        ))
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn invalidTargetsNeverReachProviderAndDebugIsRedacted() {
        let target = networkManagerVpnTarget {
            nativeOwner: ":1.23".into(),
            activeConnectionPath: "/org/freedesktop/NetworkManager/ActiveConnection/7".into(),
        };
        validate(&target).unwrap();
        assert!(!format!("{target:?}").contains(":1.23"));
        assert!(!format!("{target:?}").contains("ActiveConnection"));
        for timeout in [Duration::ZERO, Duration::MAX] {
            assert_eq!(
                deactivateNetworkManagerVpn(timeout, &target)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        for value in ["org.freedesktop.NetworkManager", ":1.bad", "", ":1"] {
            let invalid = networkManagerVpnTarget {
                nativeOwner: value.into(),
                ..target.clone()
            };
            assert_eq!(
                deactivateNetworkManagerVpn(Duration::from_secs(1), &invalid)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        for value in [
            "/",
            "/org/freedesktop/NetworkManager/ActiveConnection/../1",
            "/org/freedesktop/NetworkManager/ActiveConnection/",
        ] {
            let invalid = networkManagerVpnTarget {
                activeConnectionPath: value.into(),
                ..target.clone()
            };
            assert_eq!(
                deactivateNetworkManagerVpn(Duration::from_secs(1), &invalid)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        #[cfg(not(target_os = "linux"))]
        assert_eq!(
            deactivateNetworkManagerVpn(Duration::from_secs(1), &target)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
    }
}

/// Whole RAS VPN connection selector, not a capability or exclusive lifetime handle.
#[derive(Clone, PartialEq, Eq)]
pub struct windowsRasVpnTarget {
    pub nativeEntryGuid: String,
    pub nativeCorrelationId: String,
}
impl std::fmt::Debug for windowsRasVpnTarget {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("windowsRasVpnTarget")
            .finish_non_exhaustive()
    }
}
pub(crate) fn validateRas(target: &windowsRasVpnTarget) -> io::Result<()> {
    for value in [&target.nativeEntryGuid, &target.nativeCorrelationId] {
        if !super::manager::validGuid(value)
            || !value
                .bytes()
                .any(|byte| byte.is_ascii_hexdigit() && byte != b'0')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "RAS target requires nonzero explicit GUIDs",
            ));
        }
    }
    Ok(())
}
/// Acknowledged RAS hangup still requiring completion checks before process exit/reuse.
/// Drop neither waits nor reissues hangup. The host must supervise pending teardown.
#[must_use = "Poll RAS teardown completion before process exit or connection reuse"]
#[non_exhaustive]
pub struct windowsRasDisconnect {
    acknowledgementLate: bool,
    #[cfg(windows)]
    native: crate::platform::windows::vpn::pendingDisconnect,
}
impl windowsRasDisconnect {
    /// Native acknowledgement arrived beyond the requested begin deadline. Cleanup remains due.
    pub fn acknowledgementLate(&self) -> bool {
        self.acknowledgementLate
    }
    /// One read-only native status check. Only ERROR_INVALID_HANDLE proves teardown completion.
    /// Other errors retain uncertainty; timeout does not undo hangup. Completed reads stay true.
    pub fn isComplete(&mut self, timeout: Duration) -> io::Result<bool> {
        let deadline = deadline(timeout)?;
        #[cfg(windows)]
        {
            self.native.poll(deadline)
        }
        #[cfg(not(windows))]
        {
            let _ = deadline;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "RAS completion unavailable",
            ))
        }
    }
}
fn deadline(timeout: Duration) -> io::Result<Instant> {
    Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Invalid RAS deadline"))
}
/// Begin whole-connection RAS VPN hangup after two complete bounded identity enumerations.
/// Both GUIDs must match exactly one VPN row and its native handle must remain unchanged.
/// Requires host authorization and serialized native writers; races/reuse remain possible.
/// Success is pending cleanup, including when acknowledgementLate is true: keep the process
/// alive and poll isComplete before reuse/exit. Never treat Drop as cleanup acknowledgement.
/// No CloseHandle, dial, credentials, subentry-only request, automatic retry or elevation.
pub fn beginWindowsRasVpnDisconnect(
    timeout: Duration,
    target: &windowsRasVpnTarget,
) -> io::Result<windowsRasDisconnect> {
    let deadline = deadline(timeout)?;
    validateRas(target)?;
    #[cfg(windows)]
    {
        let (native, acknowledgementLate) =
            crate::platform::windows::vpn::disconnect(deadline, target)?;
        Ok(windowsRasDisconnect {
            native,
            acknowledgementLate,
        })
    }
    #[cfg(not(windows))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows RAS VPN control unavailable",
        ))
    }
}
#[cfg(test)]
mod rasChecks {
    use super::*;
    #[test]
    fn malformedAndZeroRasIdsNeverReachNative() {
        let target = windowsRasVpnTarget {
            nativeEntryGuid: "00000001-0002-0003-0404-040404040404".into(),
            nativeCorrelationId: "00000005-0006-0007-0808-080808080808".into(),
        };
        validateRas(&target).unwrap();
        assert!(!format!("{target:?}").contains("00000001"));
        for value in [
            "",
            "00000000-0000-0000-0000-000000000000",
            "invalid",
            "00000005-0006-0007-0808-08080808080z",
        ] {
            let invalid = windowsRasVpnTarget {
                nativeCorrelationId: value.into(),
                ..target.clone()
            };
            assert_eq!(
                beginWindowsRasVpnDisconnect(Duration::from_secs(1), &invalid)
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        for timeout in [Duration::ZERO, Duration::MAX] {
            assert_eq!(
                beginWindowsRasVpnDisconnect(timeout, &target)
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        #[cfg(not(windows))]
        assert_eq!(
            beginWindowsRasVpnDisconnect(Duration::from_secs(1), &target)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::Unsupported
        );
    }
}

/// Explicit provider target; no provider guessing, fallback or authorization is supplied.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum vpnDisconnectTarget {
    networkManager(networkManagerVpnTarget),
    windowsRas(windowsRasVpnTarget),
}
/// Provider acknowledgement preserves native cleanup requirements, not a disconnected flag.
#[must_use = "Handle pending VPN cleanup before process exit or connection reuse"]
#[non_exhaustive]
pub enum vpnDisconnectOutcome {
    /// Request accepted; observe provider state separately for teardown completion.
    networkManagerAcknowledged,
    /// Keep the process alive and poll the retained RAS teardown object.
    windowsRasPending(windowsRasDisconnect),
}
/// Dispatch one explicit provider request without weakening its validation/errors/lifecycle.
/// NetworkManager acknowledgement is not completed teardown; RAS returns pending cleanup,
/// including late acknowledgement. Unsupported native providers never trigger a fallback.
pub fn beginVpnDisconnect(
    timeout: Duration,
    target: &vpnDisconnectTarget,
) -> io::Result<vpnDisconnectOutcome> {
    match target {
        vpnDisconnectTarget::networkManager(target) => deactivateNetworkManagerVpn(timeout, target)
            .map(|()| vpnDisconnectOutcome::networkManagerAcknowledged),
        vpnDisconnectTarget::windowsRas(target) => beginWindowsRasVpnDisconnect(timeout, target)
            .map(vpnDisconnectOutcome::windowsRasPending),
    }
}
#[cfg(test)]
mod dispatchChecks {
    use super::*;
    #[test]
    fn commonDispatchPreservesInvalidAndUnsupportedNativeRequests() {
        let targets = [
            vpnDisconnectTarget::networkManager(networkManagerVpnTarget {
                nativeOwner: ":1.23".into(),
                activeConnectionPath: "/org/freedesktop/NetworkManager/ActiveConnection/7".into(),
            }),
            vpnDisconnectTarget::windowsRas(windowsRasVpnTarget {
                nativeEntryGuid: "00000001-0002-0003-0404-040404040404".into(),
                nativeCorrelationId: "00000005-0006-0007-0808-080808080808".into(),
            }),
        ];
        for target in targets {
            for timeout in [Duration::ZERO, Duration::MAX] {
                assert_eq!(
                    beginVpnDisconnect(timeout, &target).err().unwrap().kind(),
                    io::ErrorKind::InvalidInput
                );
            }
            let unsupported = match &target {
                vpnDisconnectTarget::networkManager(_) => !cfg!(target_os = "linux"),
                vpnDisconnectTarget::windowsRas(_) => !cfg!(windows),
            };
            if unsupported {
                assert_eq!(
                    beginVpnDisconnect(Duration::from_secs(1), &target)
                        .err()
                        .unwrap()
                        .kind(),
                    io::ErrorKind::Unsupported
                );
            }
            let debug = format!("{target:?}");
            for private in [":1.23", "/ActiveConnection/7", "00000001-0002"] {
                assert!(!debug.contains(private));
            }
        }
    }
}
