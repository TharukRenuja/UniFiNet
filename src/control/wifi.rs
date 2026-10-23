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
pub(crate) fn validOwner(value: &str) -> bool {
    let owner = value.strip_prefix(':').is_some_and(|value| {
        value.len() <= 128
            && value.split('.').count() >= 2
            && value
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|value| value.is_ascii_digit()))
    });
    owner
}
pub(crate) fn validate(request: &networkManagerProfileRequest) -> io::Result<()> {
    let owner = validOwner(&request.nativeOwner);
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
            assert!(validate(&networkManagerProfileRequest {
                profilePath: path.into(),
                ..request.clone()
            })
            .is_err());
        }
        assert!(validate(&networkManagerProfileRequest {
            nativeOwner: "org.freedesktop.NetworkManager".into(),
            ..request
        })
        .is_err());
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
fn validWindowsGuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}
pub(crate) fn validateWindows(request: &windowsProfileRequest) -> io::Result<()> {
    if !validWindowsGuid(&request.nativeInterfaceGuid)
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
            assert!(validateWindows(&windowsProfileRequest {
                profileName: name,
                ..request.clone()
            })
            .is_err());
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum macosPersonalSecurity {
    open,
    wpa2Personal,
    wpa3Personal,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct macosAssociationRequest {
    pub interfaceName: String,
    pub ssid: Vec<u8>,
    pub bssid: [u8; 6],
    pub security: macosPersonalSecurity,
}
pub(crate) fn validateMacos(
    request: &macosAssociationRequest,
    password: Option<&str>,
) -> io::Result<()> {
    let credential = match request.security {
        macosPersonalSecurity::open => password.is_none(),
        macosPersonalSecurity::wpa2Personal => password.is_some_and(|value| {
            !value.contains('\0')
                && ((8..=63).contains(&value.len()) && value.is_ascii()
                    || value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        }),
        macosPersonalSecurity::wpa3Personal => {
            password.is_some_and(|value| !value.contains('\0') && (1..=63).contains(&value.len()))
        }
    };
    if !credential
        || request.interfaceName.is_empty()
        || request.interfaceName.len() > 255
        || request.interfaceName.contains('\0')
        || request.ssid.is_empty()
        || request.ssid.len() > 32
        || request.bssid == [0; 6]
        || request.bssid[0] & 1 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid explicit association target or credential",
        ));
    }
    Ok(())
}
/// Associate to one exact cached native network. No active scan or security downgrade.
/// Password is borrowed separately and excluded from receipts/errors. Native NSString/framework
/// copies are not guaranteed zeroized. This may replace the current association and prompt
/// for native administrator approval. Synchronous call cannot be cancelled by deadline;
/// acknowledgement means native association result, not IP/Internet readiness. No rollback.
pub fn associateMacosNetwork(
    timeout: Duration,
    request: &macosAssociationRequest,
    password: Option<&str>,
) -> io::Result<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "Invalid association deadline")
        })?;
    validateMacos(request, password)?;
    #[cfg(target_os = "macos")]
    {
        return crate::platform::macos::wifi::associate(deadline, request, password);
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "CoreWLAN association unavailable",
        ))
    }
}
#[cfg(test)]
mod macosChecks {
    use super::*;
    #[test]
    fn credentialsAndExactIdentityBoundaries() {
        let mut request = macosAssociationRequest {
            interfaceName: "en0".into(),
            ssid: vec![0, 255],
            bssid: [2, 1, 2, 3, 4, 5],
            security: macosPersonalSecurity::open,
        };
        validateMacos(&request, None).unwrap();
        assert!(validateMacos(&request, Some("secret")).is_err());
        request.security = macosPersonalSecurity::wpa2Personal;
        assert!(validateMacos(&request, Some("short")).is_err());
        validateMacos(&request, Some("testpass")).unwrap();
        request.bssid[0] = 1;
        assert!(validateMacos(&request, Some("testpass")).is_err());
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct macosAssociationError {
    pub submissionAttempted: bool,
    pub nativeAcknowledged: bool,
    pub nativeDomain: Option<String>,
    pub nativeCode: Option<i64>,
}
impl std::fmt::Display for macosAssociationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Native association failed or exceeded its deadline")
    }
}
impl std::error::Error for macosAssociationError {}
#[cfg(any(target_os = "macos", test))]
pub(crate) fn finishMacosAssociation(
    deadline: Instant,
    result: io::Result<()>,
    attempted: bool,
    acknowledged: bool,
    domain: Option<String>,
    code: Option<i64>,
) -> io::Result<()> {
    let expired = Instant::now() >= deadline;
    if result.is_ok() && !expired {
        return Ok(());
    }
    let kind = if expired {
        io::ErrorKind::TimedOut
    } else {
        result
            .as_ref()
            .err()
            .map_or(io::ErrorKind::Other, io::Error::kind)
    };
    let domain = domain.filter(|value| {
        !value.is_empty()
            && value.len() <= 256
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    });
    Err(io::Error::new(
        kind,
        macosAssociationError {
            submissionAttempted: attempted,
            nativeAcknowledged: acknowledged,
            nativeDomain: domain,
            nativeCode: code,
        },
    ))
}
#[cfg(test)]
mod associationErrorChecks {
    use super::*;
    #[test]
    fn lateNativeDomainAndPrivacy() {
        let error = finishMacosAssociation(
            Instant::now(),
            Err(io::Error::other("private password text")),
            true,
            false,
            Some("CWErrorDomain".into()),
            Some(7),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let detail = error
            .get_ref()
            .unwrap()
            .downcast_ref::<macosAssociationError>()
            .unwrap();
        assert_eq!(detail.nativeDomain.as_deref(), Some("CWErrorDomain"));
        assert_eq!(detail.nativeCode, Some(7));
        assert!(detail.submissionAttempted);
        assert!(!format!("{error:?}").contains("password"));
        let error = finishMacosAssociation(
            Instant::now(),
            Ok(()),
            true,
            true,
            Some("bad domain text".into()),
            None,
        )
        .unwrap_err();
        let detail = error
            .get_ref()
            .unwrap()
            .downcast_ref::<macosAssociationError>()
            .unwrap();
        assert!(detail.nativeAcknowledged);
        assert_eq!(detail.nativeDomain, None);
    }
}

/// Explicitly request disconnect on one current Windows WLAN interface.
/// This can interrupt connectivity. It is never invoked implicitly after a timeout.
/// Native acknowledgement is not a completed-disconnection observation; no retry/rollback.
pub fn disconnectWindowsWifi(timeout: Duration, nativeInterfaceGuid: &str) -> io::Result<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "Invalid disconnect deadline")
        })?;
    if !validWindowsGuid(nativeInterfaceGuid) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid native interface GUID",
        ));
    }
    #[cfg(windows)]
    {
        return crate::platform::windows::wifi::disconnect(deadline, nativeInterfaceGuid);
    }
    #[cfg(not(windows))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows WLAN disconnect unavailable",
        ))
    }
}
#[cfg(test)]
mod disconnectChecks {
    use super::*;
    #[test]
    fn invalidTargetAndBudgetNeverSubmit() {
        for target in ["", "invalid", "00000000-0000-0000-0000-00000000000g"] {
            assert_eq!(
                disconnectWindowsWifi(Duration::from_secs(1), target)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        assert_eq!(
            disconnectWindowsWifi(Duration::ZERO, "00000000-0000-0000-0000-000000000001")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct macosDisassociationReceipt {
    pub nativeCallReturned: bool,
}
/// Explicitly disassociate one current CoreWLAN interface. Native method returns void;
/// receipt proves call return only, not confirmed disconnection. No implicit timeout action,
/// profile/keychain deletion, retry or rollback. Native call cannot be cancelled.
pub fn disassociateMacosWifi(
    timeout: Duration,
    interfaceName: &str,
) -> io::Result<macosDisassociationReceipt> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid disassociation deadline",
            )
        })?;
    if interfaceName.is_empty()
        || interfaceName.len() > 255
        || interfaceName
            .bytes()
            .any(|value| value == 0 || value == b'/')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid CoreWLAN interface name",
        ));
    }
    #[cfg(target_os = "macos")]
    {
        return crate::platform::macos::wifi::disassociate(deadline, interfaceName);
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "CoreWLAN disassociation unavailable",
        ))
    }
}
#[cfg(test)]
mod disassociationChecks {
    use super::*;
    #[test]
    fn invalidInterfaceNeverDispatches() {
        for name in ["", "bad/interface", "bad\0interface"] {
            assert_eq!(
                disassociateMacosWifi(Duration::from_secs(1), name)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        assert_eq!(
            disassociateMacosWifi(Duration::ZERO, "en0")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}

/// Explicit deactivation of a pinned native active-connection object, not device shutdown.
/// Acknowledgement does not confirm completed disconnection. No profile deletion or retry.
pub fn deactivateNetworkManagerConnection(
    timeout: Duration,
    target: &networkManagerProfileReceipt,
) -> io::Result<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "Invalid deactivation deadline")
        })?;
    if !validOwner(&target.nativeOwner)
        || !numbered(
            &target.activeConnectionPath,
            "/org/freedesktop/NetworkManager/ActiveConnection/",
        )
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid active connection target",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        return crate::platform::linux::wifiChanges::deactivate(deadline, target);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "NetworkManager deactivation unavailable",
        ))
    }
}

#[cfg(test)]
mod deactivationChecks {
    use super::*;
    #[test]
    fn invalidTargetNeverSubmits() {
        for (owner, path) in [
            (
                "org.freedesktop.NetworkManager",
                "/org/freedesktop/NetworkManager/ActiveConnection/9",
            ),
            (":1.7", "/"),
            (
                ":1.7",
                "/org/freedesktop/NetworkManager/ActiveConnection/notNumeric",
            ),
        ] {
            let target = networkManagerProfileReceipt {
                nativeOwner: owner.into(),
                activeConnectionPath: path.into(),
            };
            assert_eq!(
                deactivateNetworkManagerConnection(Duration::from_secs(1), &target)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum networkManagerConnectionState {
    unknown,
    activating,
    activated,
    deactivating,
    deactivated,
    other(u32),
}
#[cfg(any(target_os = "linux", test))]
pub(crate) fn connectionState(value: u32) -> networkManagerConnectionState {
    match value {
        0 => networkManagerConnectionState::unknown,
        1 => networkManagerConnectionState::activating,
        2 => networkManagerConnectionState::activated,
        3 => networkManagerConnectionState::deactivating,
        4 => networkManagerConnectionState::deactivated,
        value => networkManagerConnectionState::other(value),
    }
}
/// Read one pinned native active-connection state. Not a transition observer or Internet probe.
/// Missing objects/owner changes remain errors, never inferred deactivated states.
pub fn getNetworkManagerConnectionState(
    timeout: Duration,
    target: &networkManagerProfileReceipt,
) -> io::Result<networkManagerConnectionState> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "Invalid state query deadline")
        })?;
    if !validOwner(&target.nativeOwner)
        || !numbered(
            &target.activeConnectionPath,
            "/org/freedesktop/NetworkManager/ActiveConnection/",
        )
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid active connection target",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        return crate::platform::linux::wifiState::read(deadline, target);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "NetworkManager state unavailable",
        ))
    }
}
#[cfg(test)]
mod stateChecks {
    use super::*;
    #[test]
    fn nativeValuesPreserveUnknown() {
        assert_eq!(connectionState(0), networkManagerConnectionState::unknown);
        assert_eq!(connectionState(2), networkManagerConnectionState::activated);
        assert_eq!(
            connectionState(4),
            networkManagerConnectionState::deactivated
        );
        assert_eq!(
            connectionState(123),
            networkManagerConnectionState::other(123)
        );
    }
}

/// Native signal evidence. Reason is preserved even when unknown to this crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct networkManagerStateEvent {
    pub state: networkManagerConnectionState,
    pub nativeReason: u32,
}

/// Bounded native observations. Baseline and signal delivery are not atomic;
/// events may precede the baseline read and are not a guaranteed complete timeline.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct networkManagerObservation {
    pub baseline: Option<networkManagerConnectionState>,
    pub events: Vec<networkManagerStateEvent>,
    pub baselineOrderingUncertain: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum networkManagerObservationStop {
    deadline,
    ownerLost,
    streamEnded,
    evidenceLimit,
    invalidEvidence,
    providerUnavailable,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct networkManagerObservationError {
    pub partial: networkManagerObservation,
    pub stop: networkManagerObservationStop,
}
impl std::fmt::Display for networkManagerObservationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Native connection observation stopped; partial evidence retained")
    }
}
impl std::error::Error for networkManagerObservationError {}
#[cfg(any(target_os = "linux", test))]
pub(crate) fn observationError(
    partial: networkManagerObservation,
    stop: networkManagerObservationStop,
) -> io::Error {
    let kind = match stop {
        networkManagerObservationStop::deadline => io::ErrorKind::TimedOut,
        networkManagerObservationStop::ownerLost => io::ErrorKind::NotConnected,
        networkManagerObservationStop::streamEnded => io::ErrorKind::UnexpectedEof,
        networkManagerObservationStop::evidenceLimit
        | networkManagerObservationStop::invalidEvidence => io::ErrorKind::InvalidData,
        networkManagerObservationStop::providerUnavailable => io::ErrorKind::Other,
    };
    io::Error::new(kind, networkManagerObservationError { partial, stop })
}
#[cfg(test)]
mod observationChecks {
    use super::*;
    #[test]
    fn everyStopRetainsPartialEvidence() {
        let partial = networkManagerObservation {
            baseline: Some(networkManagerConnectionState::activating),
            events: vec![networkManagerStateEvent {
                state: networkManagerConnectionState::other(123),
                nativeReason: 456,
            }],
            baselineOrderingUncertain: true,
        };
        for stop in [
            networkManagerObservationStop::deadline,
            networkManagerObservationStop::ownerLost,
            networkManagerObservationStop::streamEnded,
            networkManagerObservationStop::evidenceLimit,
            networkManagerObservationStop::invalidEvidence,
            networkManagerObservationStop::providerUnavailable,
        ] {
            let error = observationError(partial.clone(), stop);
            let detail = error
                .get_ref()
                .unwrap()
                .downcast_ref::<networkManagerObservationError>()
                .unwrap();
            assert_eq!(detail.partial, partial);
            assert_eq!(detail.stop, stop);
        }
    }
}

/// Observe a pinned active object for one bounded window, without changing networking.
/// Success means the window ended after a baseline was read, not connection completion.
/// Baseline/signals are not atomically ordered; pre-subscription events and queued events
/// at the deadline are outside returned evidence. No gap-free timeline is promised.
/// Provider loss, malformed evidence and retention limits return typed partial history.
/// Native transport allocates messages before the decoder's size bounds are applied.
pub fn observeNetworkManagerConnection(
    timeout: Duration,
    target: &networkManagerProfileReceipt,
) -> io::Result<networkManagerObservation> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Invalid observation window"))?;
    if !validOwner(&target.nativeOwner)
        || !numbered(
            &target.activeConnectionPath,
            "/org/freedesktop/NetworkManager/ActiveConnection/",
        )
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid active connection target",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        return crate::platform::linux::wifiObserver::read(deadline, target);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "NetworkManager observation unavailable",
        ))
    }
}

/// Selected Windows ACM scalar evidence. No profile, SSID or XML is retained.
/// An event is interface-scoped, not correlated with one caller's request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct windowsConnectionEvent {
    pub nativeCode: u32,
    pub nativeReason: Option<u32>,
    pub nativeConnectionMode: Option<i32>,
    pub nativeBssType: Option<i32>,
    pub nativeSecurityEnabled: Option<bool>,
    pub nativeFlags: Option<u32>,
}

/// Interface snapshot and subsequent ACM evidence; ordering is not atomic.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct windowsConnectionObservation {
    pub baselineNativeState: Option<i32>,
    pub events: Vec<windowsConnectionEvent>,
    pub baselineOrderingUncertain: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct windowsConnectionObservationError {
    pub partial: windowsConnectionObservation,
    pub nativeOsError: Option<i32>,
    pub notificationLoss: bool,
    pub cleanupNativeError: Option<i32>,
    pub callbackStateRetained: bool,
}
impl std::fmt::Display for windowsConnectionObservationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Native Windows connection observation failed; partial evidence retained")
    }
}
impl std::error::Error for windowsConnectionObservationError {}

/// Observe selected ACM connection events on one explicit Windows WLAN interface.
/// No connect/disconnect/scan, profile/SSID/XML copy or request correlation.
/// Success means the observation window ended, not that a connection succeeded.
/// Native setup and callback teardown are cooperative and can exceed the window.
pub fn observeWindowsConnection(
    timeout: Duration,
    nativeInterfaceGuid: &str,
) -> io::Result<windowsConnectionObservation> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Invalid observation window"))?;
    if !validWindowsGuid(nativeInterfaceGuid) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid native interface GUID",
        ));
    }
    #[cfg(windows)]
    {
        return crate::platform::windows::wifi::observeConnection(deadline, nativeInterfaceGuid);
    }
    #[cfg(not(windows))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows WLAN observation unavailable",
        ))
    }
}

#[cfg(test)]
mod windowsObservationChecks {
    use super::*;
    #[test]
    fn invalidWindowsObservationNeverReachesNative() {
        let guid = "01234567-89ab-cdef-0123-456789abcdef";
        for timeout in [Duration::ZERO, Duration::MAX] {
            assert_eq!(
                observeWindowsConnection(timeout, guid).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        for target in [
            "",
            "000000000000000000000000000000000000",
            "{01234567-89ab-cdef-0123-456789abcdef}",
            "01234567-89ab-cdef-0123-456789abcdeg",
        ] {
            assert_eq!(
                observeWindowsConnection(Duration::from_secs(1), target)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        #[cfg(not(windows))]
        assert_eq!(
            observeWindowsConnection(Duration::from_secs(1), guid)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
    }
}

/// CoreWLAN hints do not contain a new link state or a request token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum macosConnectionEvent {
    linkChanged,
    powerChanged,
    subsystemInterrupted,
    subsystemInvalidated,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct macosConnectionSnapshot {
    pub power: crate::system::wifi::macosWifiPower,
    pub reportedServiceActive: bool,
    pub nativeMode: i64,
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct macosConnectionObservation {
    pub baseline: Option<macosConnectionSnapshot>,
    pub events: Vec<macosConnectionEvent>,
    pub baselineOrderingUncertain: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct macosConnectionObservationError {
    pub partial: macosConnectionObservation,
    pub nativeDomain: Option<String>,
    pub nativeCode: Option<i64>,
    pub notificationLoss: bool,
    pub cleanupNativeDomain: Option<String>,
    pub cleanupNativeCode: Option<i64>,
}
impl std::fmt::Display for macosConnectionObservationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Native CoreWLAN observation failed; partial evidence retained")
    }
}
impl std::error::Error for macosConnectionObservationError {}
/// Collect CoreWLAN link/power change hints without reading SSID/BSSID or changing networking.
/// Requires the host's native event delivery and com.apple.wifi.events entitlement.
/// Call from a worker while the application's native event loop runs. No event-loop creation,
/// consent bypass, retry or request correlation. Native setup/cleanup may exceed the window.
pub fn observeMacosConnection(
    timeout: Duration,
    interfaceName: &str,
) -> io::Result<macosConnectionObservation> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Invalid observation window"))?;
    if interfaceName.is_empty()
        || interfaceName.len() > 255
        || interfaceName.chars().any(char::is_control)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid CoreWLAN interface name",
        ));
    }
    #[cfg(target_os = "macos")]
    {
        return crate::platform::macos::wifi::observeConnection(deadline, interfaceName);
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "CoreWLAN observation unavailable",
        ))
    }
}
#[cfg(test)]
mod macosObservationChecks {
    use super::*;
    #[test]
    fn invalidMacosObservationNeverReachesNative() {
        for timeout in [Duration::ZERO, Duration::MAX] {
            assert_eq!(
                observeMacosConnection(timeout, "en0").unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        for name in ["".into(), "en0\n".into(), "a".repeat(256), "en\0".into()] {
            assert_eq!(
                observeMacosConnection(Duration::from_secs(1), &name)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        #[cfg(not(target_os = "macos"))]
        assert_eq!(
            observeMacosConnection(Duration::from_secs(1), "en0")
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
    }
}

/// Explicit provider targets avoid pretending that OS identity schemes are interchangeable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum connectionObservationTarget {
    networkManagerActive(networkManagerProfileReceipt),
    windowsInterface(String),
    macosInterface(String),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum connectionObservation {
    networkManager(networkManagerObservation),
    windows(windowsConnectionObservation),
    macos(macosConnectionObservation),
}
/// One entrypoint preserving native evidence and each provider's typed partial errors.
/// Window completion is not association, address, routing or Internet readiness.
pub fn observeConnection(
    timeout: Duration,
    target: &connectionObservationTarget,
) -> io::Result<connectionObservation> {
    match target {
        connectionObservationTarget::networkManagerActive(target) => {
            observeNetworkManagerConnection(timeout, target)
                .map(connectionObservation::networkManager)
        }
        connectionObservationTarget::windowsInterface(target) => {
            observeWindowsConnection(timeout, target).map(connectionObservation::windows)
        }
        connectionObservationTarget::macosInterface(target) => {
            observeMacosConnection(timeout, target).map(connectionObservation::macos)
        }
    }
}
#[cfg(test)]
mod observationDispatchChecks {
    use super::*;
    #[test]
    fn dispatchRetainsNativeValidationWithoutOpeningProviders() {
        for target in [
            connectionObservationTarget::networkManagerActive(networkManagerProfileReceipt {
                nativeOwner: "bad".into(),
                activeConnectionPath: "/bad".into(),
            }),
            connectionObservationTarget::windowsInterface("bad".into()),
            connectionObservationTarget::macosInterface("bad\n".into()),
        ] {
            assert_eq!(
                observeConnection(Duration::from_secs(1), &target)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(
                observeConnection(Duration::ZERO, &target)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }
}
