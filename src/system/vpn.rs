//! Provider-scoped VPN inventory; not a complete tunnel or encrypted-traffic detector.
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    io,
    time::{Duration, Instant},
};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct networkManagerVpnConnection {
    pub activeConnectionPath: String,
    pub nativeConnectionType: String,
    pub nativeVpnFlag: bool,
    pub nativeConnectionState: u32,
    pub nativeVpnState: Option<u32>,
    pub defaultIpv4: bool,
    pub defaultIpv6: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct networkManagerVpnSnapshot {
    pub nativeOwner: String,
    pub connections: Vec<networkManagerVpnConnection>,
    pub truncated: bool,
}
/// List NM active objects reporting Vpn=true or Type=wireguard, including attempts.
/// No settings, names/UUIDs, banners, credentials or peer keys are read.
/// States/default flags are sequential native evidence, not encryption/routing proof.
/// Does not cover unmanaged tunnels, other managers or all virtual interfaces.
pub fn listNetworkManagerVpnConnections(
    timeout: Duration,
    maxRecords: usize,
) -> io::Result<networkManagerVpnSnapshot> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid VPN inventory deadline",
            )
        })?;
    if maxRecords > 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "VPN inventory limit exceeds4096",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        return crate::platform::linux::vpn::read(deadline, maxRecords);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "NetworkManager VPN inventory unavailable",
        ))
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn invalidBudgetsNeverConnect() {
        for timeout in [Duration::ZERO, Duration::MAX] {
            assert_eq!(
                listNetworkManagerVpnConnections(timeout, 1)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        assert_eq!(
            listNetworkManagerVpnConnections(Duration::from_secs(1), 4097)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}

/// RAS includes dial-up and other non-VPN sessions. IDs are native metadata, not capabilities.
#[derive(Clone, PartialEq, Eq)]
pub struct windowsRasConnection {
    pub nativeDeviceType: Option<String>,
    pub nativeEntryGuid: Option<String>,
    pub nativeCorrelationId: Option<String>,
    pub nativeSubEntry: u32,
    pub nativeFlags: u32,
    pub nativeState: i32,
    pub nativeSubstate: i32,
    pub nativeConnectionError: u32,
}
impl std::fmt::Debug for windowsRasConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("windowsRasConnection")
            .field("nativeState", &self.nativeState)
            .field("nativeSubstate", &self.nativeSubstate)
            .field("nativeConnectionError", &self.nativeConnectionError)
            .finish_non_exhaustive()
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct windowsRasSnapshot {
    pub connections: Vec<windowsRasConnection>,
    pub truncated: bool,
}
/// Read active RAS rows and their later native status, without dialing or closing sessions.
/// No profile/device/phone-book names, phone numbers, endpoints or handles are exported.
/// Native calls are blocking/cooperative; disappearing rows fail the query, not disconnected.
/// Not all third-party VPNs/tunnel interfaces are RAS, and RAS rows may be non-VPN.
pub fn listWindowsRasConnections(
    timeout: Duration,
    maxRecords: usize,
) -> io::Result<windowsRasSnapshot> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid RAS inventory deadline",
            )
        })?;
    if maxRecords > 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "RAS inventory limit exceeds4096",
        ));
    }
    #[cfg(windows)]
    {
        return crate::platform::windows::vpn::read(deadline, maxRecords);
    }
    #[cfg(not(windows))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows RAS inventory unavailable",
        ))
    }
}
#[cfg(test)]
mod rasChecks {
    use super::*;
    #[test]
    fn invalidRasBudgetsNeverReachNative() {
        for timeout in [Duration::ZERO, Duration::MAX] {
            assert_eq!(
                listWindowsRasConnections(timeout, 1).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        assert_eq!(
            listWindowsRasConnections(Duration::from_secs(1), 4097)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        #[cfg(not(windows))]
        assert_eq!(
            listWindowsRasConnections(Duration::from_secs(1), 1)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
    }
}

/// Configured PPP/IPSec services, not a complete list of active VPN tunnels.
#[derive(Clone, PartialEq, Eq)]
pub struct macosConnectionService {
    pub nativeServiceId: String,
    pub nativeInterfaceType: String,
    pub reportedEnabled: bool,
    /// Read only for PPP; other service types have no inferred status.
    pub nativeConnectionStatus: Option<i32>,
}
impl std::fmt::Debug for macosConnectionService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("macosConnectionService")
            .field("reportedEnabled", &self.reportedEnabled)
            .field("nativeConnectionStatus", &self.nativeConnectionStatus)
            .finish_non_exhaustive()
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct macosConnectionServiceSnapshot {
    pub services: Vec<macosConnectionService>,
    pub truncated: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct macosServiceQueryError {
    pub nativeCode: i32,
}
impl std::fmt::Display for macosServiceQueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Native SystemConfiguration service query failed")
    }
}
impl std::error::Error for macosServiceQueryError {}
/// Read configured PPP/IPSec services and PPP status without options, secrets or mutation.
/// Not all PPP is VPN, and this does not enumerate other apps' Network Extension tunnels.
/// Blocking native calls are cooperative, snapshots sequential; IDs are not authorization.
pub fn listMacosConnectionServices(
    timeout: Duration,
    maxRecords: usize,
) -> io::Result<macosConnectionServiceSnapshot> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid service inventory deadline",
            )
        })?;
    if maxRecords > 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Service inventory limit exceeds4096",
        ));
    }
    #[cfg(target_os = "macos")]
    {
        return crate::platform::macos::vpn::read(deadline, maxRecords);
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SystemConfiguration service inventory unavailable",
        ))
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum vpnInventoryProvider {
    networkManager,
    windowsRas,
    macosServices,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum vpnInventory {
    networkManager(networkManagerVpnSnapshot),
    windowsRas(windowsRasSnapshot),
    macosServices(macosConnectionServiceSnapshot),
}
/// Explicit provider dispatch preserves different scopes and native errors.
pub fn listVpnInventory(
    timeout: Duration,
    maxRecords: usize,
    provider: vpnInventoryProvider,
) -> io::Result<vpnInventory> {
    match provider {
        vpnInventoryProvider::networkManager => {
            listNetworkManagerVpnConnections(timeout, maxRecords).map(vpnInventory::networkManager)
        }
        vpnInventoryProvider::windowsRas => {
            listWindowsRasConnections(timeout, maxRecords).map(vpnInventory::windowsRas)
        }
        vpnInventoryProvider::macosServices => {
            listMacosConnectionServices(timeout, maxRecords).map(vpnInventory::macosServices)
        }
    }
}
#[cfg(test)]
mod serviceChecks {
    use super::*;
    #[test]
    fn unifiedProvidersKeepValidationAndUnsupportedScope() {
        for provider in [
            vpnInventoryProvider::networkManager,
            vpnInventoryProvider::windowsRas,
            vpnInventoryProvider::macosServices,
        ] {
            assert_eq!(
                listVpnInventory(Duration::ZERO, 1, provider)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(
                listVpnInventory(Duration::from_secs(1), 4097, provider)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        assert_eq!(
            listMacosConnectionServices(Duration::MAX, 1)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        #[cfg(not(target_os = "macos"))]
        assert_eq!(
            listVpnInventory(
                Duration::from_secs(1),
                1,
                vpnInventoryProvider::macosServices
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::Unsupported
        );
        let error = io::Error::other(macosServiceQueryError { nativeCode: 1001 });
        assert_eq!(
            error
                .get_ref()
                .unwrap()
                .downcast_ref::<macosServiceQueryError>()
                .unwrap()
                .nativeCode,
            1001
        );
        assert_eq!(error.raw_os_error(), None);
    }
}
