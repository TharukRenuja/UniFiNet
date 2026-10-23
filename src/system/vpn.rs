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
