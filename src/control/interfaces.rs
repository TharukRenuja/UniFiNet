//! Explicit native interface changes. The embedding host owns request authorization.
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    io,
    time::{Duration, Instant},
};
/// Native scopes differ: Linux link MTU is not Windows per-IP-family NlMtu.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum interfaceMtuTarget {
    /// Index in the calling thread's current network namespace. Not a retained identity.
    linuxLink { interfaceIndex: u32 },
    /// LUID and explicit address family in the calling process network compartment.
    windowsIpInterface {
        interfaceLuid: u64,
        family: crate::system::addressFamily,
    },
    /// Native interface name, without a persistent SystemConfiguration profile change.
    macosLink { interfaceName: String },
}
/// Native acknowledgement, not a persistent setting or a promise about later state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct interfaceMtuReceipt {
    pub target: interfaceMtuTarget,
    pub requestedMtuBytes: u32,
}
/// A failed or late request may already have changed the interface. Never retry blindly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct interfaceChangeError {
    pub submissionAttempted: bool,
    pub nativeAcknowledged: bool,
    pub nativeOsError: Option<i32>,
}
impl std::fmt::Display for interfaceChangeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Native interface operation failed or exceeded its deadline")
    }
}
impl std::error::Error for interfaceChangeError {}
/// Compatibility name for MTU callers; both names identify the same concrete error.
pub type interfaceMtuError = interfaceChangeError;
/// Change exactly one native MTU, without elevation, retries or automatic rollback.
///
/// Linux uses one RTM_SETLINK/IFLA_MTU request and validates its kernel acknowledgement.
/// Windows reads the selected family row and writes it with NlMtu changed; IPv4
/// SitePrefixLength is zeroed as required by the native API. Other concurrent row
/// updates can be overwritten: the host must coordinate writers. macOS uses SIOCSIFMTU.
/// No flags, addresses, profiles or persistent network-manager configuration are changed
/// explicitly. Native MTU changes can affect protocol state and active connections.
/// The caller must authorize both the target and value. Indices can be reused; this is
/// not an atomic compare-and-set or an interface-lifetime identity. Managers may revert it.
/// The synchronous deadline is cooperative; expiry cannot retract an attempted change.
/// No native configuration call is made on unsupported platforms or invalid input.
pub fn setInterfaceMtu(
    timeout: Duration,
    target: &interfaceMtuTarget,
    mtuBytes: u32,
) -> io::Result<interfaceMtuReceipt> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "Invalid MTU operation timeout")
        })?;
    if mtuBytes == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MTU must be nonzero",
        ));
    }
    match target {
        interfaceMtuTarget::linuxLink { interfaceIndex } => {
            if *interfaceIndex == 0 || *interfaceIndex > i32::MAX as u32 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Invalid native interface index",
                ));
            }
            #[cfg(target_os = "linux")]
            crate::platform::linux::configure::setMtu(deadline, *interfaceIndex, mtuBytes)?;
            #[cfg(not(target_os = "linux"))]
            {
                let _ = deadline;
                return Err(unsupported());
            }
        }
        interfaceMtuTarget::windowsIpInterface {
            interfaceLuid,
            family,
        } => {
            if *interfaceLuid == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Interface LUID must be nonzero",
                ));
            }
            #[cfg(windows)]
            crate::platform::windows::configure::setMtu(
                deadline,
                *interfaceLuid,
                *family,
                mtuBytes,
            )?;
            #[cfg(not(windows))]
            {
                let _ = (deadline, family);
                return Err(unsupported());
            }
        }
        interfaceMtuTarget::macosLink { interfaceName } => {
            if interfaceName.is_empty()
                || interfaceName.len() >= 16
                || interfaceName.as_bytes().contains(&0)
                || mtuBytes > i32::MAX as u32
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Invalid native interface name or MTU",
                ));
            }
            #[cfg(target_os = "macos")]
            crate::platform::macos::configure::setMtu(deadline, interfaceName, mtuBytes)?;
            #[cfg(not(target_os = "macos"))]
            {
                let _ = deadline;
                return Err(unsupported());
            }
        }
    }
    Ok(interfaceMtuReceipt {
        target: target.clone(),
        requestedMtuBytes: mtuBytes,
    })
}
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "Interface target requires its native operating system",
    )
}
pub(crate) fn finishInterfaceChange(
    deadline: Instant,
    result: io::Result<()>,
    attempted: bool,
    acknowledged: bool,
) -> io::Result<()> {
    let expired = crate::system::timeout::remaining(deadline).is_err();
    let result = match result {
        Ok(()) if expired => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Interface operation deadline expired",
        )),
        result => result,
    };
    result.map_err(|error| {
        io::Error::new(
            if expired {
                io::ErrorKind::TimedOut
            } else {
                error.kind()
            },
            interfaceChangeError {
                submissionAttempted: attempted,
                nativeAcknowledged: acknowledged,
                nativeOsError: error.raw_os_error(),
            },
        )
    })
}

#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn lateNativeFailurePreservesCodeAndAcknowledgement() {
        let deadline = Instant::now();
        for acknowledged in [false, true] {
            let error = finishInterfaceChange(
                deadline,
                Err(io::Error::from_raw_os_error(5)),
                true,
                acknowledged,
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            let detail = error
                .get_ref()
                .unwrap()
                .downcast_ref::<interfaceMtuError>()
                .unwrap();
            assert!(detail.submissionAttempted);
            assert_eq!(detail.nativeAcknowledged, acknowledged);
            assert_eq!(detail.nativeOsError, Some(5));
        }
        let error = finishInterfaceChange(deadline, Ok(()), true, true).unwrap_err();
        assert!(
            error
                .get_ref()
                .unwrap()
                .downcast_ref::<interfaceMtuError>()
                .unwrap()
                .nativeAcknowledged
        );
    }
}

/// Native administrative state, not carrier, Internet access, Wi-Fi power or device removal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum interfaceAdminState {
    up,
    down,
}
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum interfaceLinkTarget {
    linuxLink { interfaceIndex: u32 },
    windowsLink { interfaceIndex: u32 },
    macosLink { interfaceName: String },
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct interfaceAdminReceipt {
    pub target: interfaceLinkTarget,
    pub requestedState: interfaceAdminState,
}
/// Set only native administrative up/down state. May disrupt connections, addresses,
/// routes and protocol state as native side effects. No auto-elevation, persistence,
/// retry, manager coordination or rollback. Native acknowledgement is not operational
/// connectivity or proof of later state. Target names/indices are not retained lifetimes.
/// macOS reads/patches native flags; concurrent writers can lose updates. Host must
/// authorize the operation and coordinate writers. Errors are interfaceChangeError.
pub fn setInterfaceAdminState(
    timeout: Duration,
    target: &interfaceLinkTarget,
    state: interfaceAdminState,
) -> io::Result<interfaceAdminReceipt> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid interface operation timeout",
            )
        })?;
    let enabled = state == interfaceAdminState::up;
    match target {
        interfaceLinkTarget::linuxLink { interfaceIndex } => {
            if *interfaceIndex == 0 || *interfaceIndex > i32::MAX as u32 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Invalid native interface index",
                ));
            }
            #[cfg(target_os = "linux")]
            crate::platform::linux::configure::setAdminState(deadline, *interfaceIndex, enabled)?;
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (deadline, enabled);
                return Err(unsupported());
            }
        }
        interfaceLinkTarget::windowsLink { interfaceIndex } => {
            if *interfaceIndex == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Interface index must be nonzero",
                ));
            }
            #[cfg(windows)]
            crate::platform::windows::configure::setAdminState(deadline, *interfaceIndex, enabled)?;
            #[cfg(not(windows))]
            {
                let _ = (deadline, enabled);
                return Err(unsupported());
            }
        }
        interfaceLinkTarget::macosLink { interfaceName } => {
            if interfaceName.is_empty()
                || interfaceName.len() >= 16
                || interfaceName.as_bytes().contains(&0)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Invalid native interface name",
                ));
            }
            #[cfg(target_os = "macos")]
            crate::platform::macos::configure::setAdminState(deadline, interfaceName, enabled)?;
            #[cfg(not(target_os = "macos"))]
            {
                let _ = (deadline, enabled);
                return Err(unsupported());
            }
        }
    }
    Ok(interfaceAdminReceipt {
        target: target.clone(),
        requestedState: state,
    })
}
