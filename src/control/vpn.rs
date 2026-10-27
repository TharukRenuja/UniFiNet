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
