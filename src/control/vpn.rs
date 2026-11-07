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
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Invalid VPN control deadline"))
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

/// Explicit configured PPP service; PPP is not necessarily VPN or NetworkExtension.
#[derive(Clone, PartialEq, Eq)]
pub struct macosPppTarget {
    pub nativeServiceId: String,
    /// Explicitly override other applications' connection interest; host must authorize this.
    pub forceDisconnect: bool,
}
impl std::fmt::Debug for macosPppTarget {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("macosPppTarget")
            .field("forceDisconnect", &self.forceDisconnect)
            .finish_non_exhaustive()
    }
}
pub(crate) fn validatePpp(target: &macosPppTarget) -> io::Result<()> {
    if target.nativeServiceId.is_empty()
        || target.nativeServiceId.encode_utf16().count() > 256
        || target.nativeServiceId.chars().any(char::is_control)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid explicit PPP service ID",
        ));
    }
    Ok(())
}
/// SCError is a SystemConfiguration code, not an errno/Win32 code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct macosPppStopError {
    pub submissionAttempted: bool,
    pub nativeAcknowledged: bool,
    pub nativeCode: Option<i32>,
}
impl std::fmt::Display for macosPppStopError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Native PPP stop failed or exceeded its deadline")
    }
}
impl std::error::Error for macosPppStopError {}
#[cfg(any(target_os = "macos", test))]
pub(crate) fn stopFailure(deadline: Instant, error: io::Error, attempted: bool) -> io::Error {
    let nativeCode = error
        .get_ref()
        .and_then(|error| error.downcast_ref::<crate::system::vpn::macosServiceQueryError>())
        .map(|error| error.nativeCode);
    io::Error::new(
        if Instant::now() >= deadline {
            io::ErrorKind::TimedOut
        } else {
            error.kind()
        },
        macosPppStopError {
            submissionAttempted: attempted,
            nativeAcknowledged: false,
            nativeCode,
        },
    )
}
/// Retained status reference after an accepted asynchronous PPP stop.
#[must_use = "Observe native PPP status; acceptance is not completed disconnection"]
#[non_exhaustive]
pub struct macosPppStop {
    acknowledgementLate: bool,
    #[cfg(target_os = "macos")]
    native: crate::platform::macos::vpn::pppStop,
}
impl macosPppStop {
    pub fn acknowledgementLate(&self) -> bool {
        self.acknowledgementLate
    }
    /// Raw current SCNetworkConnectionStatus, preserving unknown values. Zero is currently
    /// disconnected, not proof of this request's causality or permanent disconnection.
    /// Native invalid-service status is an error; it never means disconnected.
    pub fn nativeStatus(&self, timeout: Duration) -> io::Result<i32> {
        let deadline = deadline(timeout)?;
        #[cfg(target_os = "macos")]
        {
            self.native.status(deadline)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = deadline;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "PPP status unavailable",
            ))
        }
    }
}
/// Request an explicit configured PPP service stop without preferences writes or secrets.
/// Non-PPP services are rejected. forceDisconnect=false preserves native arbitration; true
/// can disconnect other apps. Host authorization and serialized configuration writers required.
/// Returns a retained status reference even for late acknowledgement. Drop releases only the
/// reference, not an automatic stop/retry/rollback. No NetworkExtension/IPSec emulation.
pub fn beginMacosPppStop(timeout: Duration, target: &macosPppTarget) -> io::Result<macosPppStop> {
    let deadline = deadline(timeout)?;
    validatePpp(target)?;
    #[cfg(target_os = "macos")]
    {
        let (native, acknowledgementLate) =
            crate::platform::macos::vpn::beginStop(deadline, target)?;
        Ok(macosPppStop {
            native,
            acknowledgementLate,
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "macOS PPP control unavailable",
        ))
    }
}
#[cfg(test)]
mod pppChecks {
    use super::*;
    #[test]
    fn invalidPppTargetsFailBeforeNativeAndDebugRedactsId() {
        let target = macosPppTarget {
            nativeServiceId: "private-service-id".into(),
            forceDisconnect: false,
        };
        validatePpp(&target).unwrap();
        assert!(!format!("{target:?}").contains("private-service-id"));
        for timeout in [Duration::ZERO, Duration::MAX] {
            assert_eq!(
                beginMacosPppStop(timeout, &target).err().unwrap().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        for id in ["".into(), "bad\0id".into(), "a".repeat(257)] {
            let invalid = macosPppTarget {
                nativeServiceId: id,
                ..target.clone()
            };
            assert_eq!(
                beginMacosPppStop(Duration::from_secs(1), &invalid)
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        #[cfg(not(target_os = "macos"))]
        assert_eq!(
            beginMacosPppStop(Duration::from_secs(1), &target)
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
    macosPpp(macosPppTarget),
}
/// Provider acknowledgement preserves native cleanup requirements, not a disconnected flag.
#[must_use = "Handle provider acknowledgement and pending cleanup requirements"]
#[non_exhaustive]
pub enum vpnDisconnectOutcome {
    /// Request accepted; observe provider state separately for teardown completion.
    networkManagerAcknowledged,
    /// Keep the process alive and poll the retained RAS teardown object.
    windowsRasPending(windowsRasDisconnect),
    /// Accepted arbitrated PPP request; inspect retained current native status.
    macosPppAccepted(macosPppStop),
}
/// Dispatch one explicit provider request without weakening its validation/errors/lifecycle.
/// NetworkManager acknowledgement is not completed teardown; RAS returns pending cleanup,
/// including late acknowledgement. PPP retains current native status/arbitration semantics.
/// Unsupported native providers never trigger a fallback.
pub fn beginVpnDisconnect(
    timeout: Duration,
    target: &vpnDisconnectTarget,
) -> io::Result<vpnDisconnectOutcome> {
    match target {
        vpnDisconnectTarget::networkManager(target) => deactivateNetworkManagerVpn(timeout, target)
            .map(|()| vpnDisconnectOutcome::networkManagerAcknowledged),
        vpnDisconnectTarget::windowsRas(target) => beginWindowsRasVpnDisconnect(timeout, target)
            .map(vpnDisconnectOutcome::windowsRasPending),
        vpnDisconnectTarget::macosPpp(target) => {
            beginMacosPppStop(timeout, target).map(vpnDisconnectOutcome::macosPppAccepted)
        }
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
            vpnDisconnectTarget::macosPpp(macosPppTarget {
                nativeServiceId: "private-service-id".into(),
                forceDisconnect: false,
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
                vpnDisconnectTarget::macosPpp(_) => !cfg!(target_os = "macos"),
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
            for private in [
                ":1.23",
                "/ActiveConnection/7",
                "00000001-0002",
                "private-service-id",
            ] {
                assert!(!debug.contains(private));
            }
        }
    }
}

/// Scalar view of the calling app's Personal VPN manager, not all system tunnels.
/// Native status retains Apple's NEVPNStatus value, including unknown future values.
#[cfg(feature = "macosVpn")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct macosPersonalVpnStatus {
    pub configured: bool,
    pub enabled: bool,
    pub onDemandEnabled: bool,
    pub nativeStatus: isize,
}
#[cfg(all(feature = "macosVpn", target_os = "macos"))]
pub use crate::platform::macos::personal::macosPersonalVpnError;
#[cfg(all(feature = "macosVpn", not(target_os = "macos")))]
#[derive(Debug)]
#[non_exhaustive]
pub enum macosPersonalVpnError {
    missingConfiguration,
    callbackFailure,
}
/// Load current app-owned Personal VPN preferences on the macOS main thread.
/// Requires native entitlement/signing policy and a live main run loop. No settings,
/// credentials, connection start/stop, activation or elevation are performed.
/// Only one wrapper request may be pending; hosts must serialize direct singleton use too.
/// Completion has no hard deadline/cancellation; do not retry unacknowledged work.
/// Early Err does not call completion. Callback panics are contained (panic hooks may log).
/// Flags/status are a non-atomic view, not route, encryption or Internet reachability proof.
#[cfg(feature = "macosVpn")]
pub fn requestMacosPersonalVpnStatus(
    completion: impl FnOnce(Result<macosPersonalVpnStatus, macosPersonalVpnError>) + Send + 'static,
) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        crate::platform::macos::personal::request(
            crate::platform::macos::personal::operation::read,
            completion,
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = completion;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Personal VPN manager unavailable",
        ))
    }
}

#[cfg(all(test, feature = "macosVpn", not(target_os = "macos")))]
mod personalChecks {
    #[test]
    fn unavailableDoesNotInvokeCompletion() {
        let result = super::requestMacosPersonalVpnStatus(|_| panic!("unexpected completion"));
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::Unsupported);
        for action in [
            super::macosPersonalVpnAction::start,
            super::macosPersonalVpnAction::stop,
        ] {
            let result =
                super::requestMacosPersonalVpnChange(action, |_| panic!("unexpected control"));
            assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::Unsupported);
        }
        let value = super::macosPersonalVpnStatus {
            configured: false,
            enabled: false,
            onDemandEnabled: false,
            nativeStatus: 12345,
        };
        assert_eq!(value.nativeStatus, 12345);
    }
}

/// Explicit request for the caller's already configured Personal VPN.
#[cfg(feature = "macosVpn")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum macosPersonalVpnAction {
    start,
    stop,
}
/// Load app-owned preferences, then submit exactly one native start or stop request.
/// Shares main-thread, run-loop, serialization and no-hard-deadline rules with status reads.
/// Missing configuration rejects before control. Start uses saved configuration, no options
/// or credentials; native failures are retained. Stop has no native error acknowledgement.
/// Success returns status immediately after submission, NOT completed connection/teardown.
/// Serialization ends at submission acknowledgement, not at completed native transition.
/// Host timeout/callbackFailure cannot retract control or establish that nothing was applied.
/// Can change routes and interrupt traffic; native policy/on-demand/external changes can race.
/// No settings writes, profile creation, retry, rollback, escalation or guaranteed leak protection.
#[cfg(feature = "macosVpn")]
pub fn requestMacosPersonalVpnChange(
    action: macosPersonalVpnAction,
    completion: impl FnOnce(Result<macosPersonalVpnStatus, macosPersonalVpnError>) + Send + 'static,
) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use crate::platform::macos::personal::{operation, request};
        request(
            match action {
                macosPersonalVpnAction::start => operation::start,
                macosPersonalVpnAction::stop => operation::stop,
            },
            completion,
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (action, completion);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Personal VPN control unavailable",
        ))
    }
}
