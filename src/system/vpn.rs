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
