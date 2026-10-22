//! Explicit runtime unicast address creation; the host owns authorization.
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    io,
    net::IpAddr,
    time::{Duration, Instant},
};
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum addressTarget {
    linux { interfaceIndex: u32 },
    windows { interfaceLuid: u64 },
    macos { interfaceName: String },
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct addressSpec {
    pub target: addressTarget,
    pub address: IpAddr,
    pub prefixLength: u8,
}
/// Acknowledgement only: address usability, DAD completion and persistence are not established.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct addressReceipt {
    pub requested: addressSpec,
}
fn validate(spec: &addressSpec) -> io::Result<()> {
    let invalidTarget = match &spec.target {
        addressTarget::linux { interfaceIndex } => {
            *interfaceIndex == 0 || *interfaceIndex > i32::MAX as u32
        }
        addressTarget::windows { interfaceLuid } => *interfaceLuid == 0,
        addressTarget::macos { interfaceName } => {
            interfaceName.is_empty()
                || interfaceName.len() >= 16
                || interfaceName
                    .bytes()
                    .any(|value| value == 0 || value == b'/')
        }
    };
    let invalidAddress = spec.address.is_unspecified()
        || spec.address.is_multicast()
        || spec.address == IpAddr::V4(std::net::Ipv4Addr::BROADCAST);
    if invalidTarget
        || invalidAddress
        || spec.prefixLength > if spec.address.is_ipv4() { 32 } else { 128 }
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid interface address specification",
        ));
    }
    Ok(())
}
/// Add a runtime address. Linux/Windows reject duplicates natively; macOS preflights them. Native source selection/prefix routes may change; no profile or
/// DHCP operation is requested. Infinite native lifetime is requested, not reboot persistence.
/// No retry, elevation or rollback. A late/error outcome can follow an attempted mutation;
/// inspect networkChangeError and never retry blindly. Host bits are preserved.
/// macOS preflight is not atomic: a concurrent alias can be updated by its native ioctl.
/// The host must coordinate writers. No exclusive ownership is established.
/// Interface indices are reusable, and successful submission does not establish ownership.
pub fn addInterfaceAddress(timeout: Duration, spec: &addressSpec) -> io::Result<addressReceipt> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid address operation timeout",
            )
        })?;
    validate(spec)?;
    #[cfg(target_os = "linux")]
    if let addressTarget::linux { interfaceIndex } = spec.target {
        crate::platform::linux::addressChanges::addAddress(
            deadline,
            interfaceIndex,
            spec.address,
            spec.prefixLength,
        )?;
        return Ok(addressReceipt {
            requested: spec.clone(),
        });
    }
    #[cfg(windows)]
    if let addressTarget::windows { interfaceLuid } = spec.target {
        crate::platform::windows::addressChanges::addAddress(
            deadline,
            interfaceLuid,
            spec.address,
            spec.prefixLength,
        )?;
        return Ok(addressReceipt {
            requested: spec.clone(),
        });
    }
    #[cfg(target_os = "macos")]
    if let addressTarget::macos { ref interfaceName } = spec.target {
        crate::platform::macos::addressChanges::addAddress(
            deadline,
            interfaceName,
            spec.address,
            spec.prefixLength,
        )?;
        return Ok(addressReceipt {
            requested: spec.clone(),
        });
    }
    let _ = deadline;
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Native address target not implemented on this platform",
    ))
}
/// Remove one matching native address with provider-specific preflight guards.
/// macOS IPv4 checks presence/prefix; it has no creator/lifetime evidence.
/// macOS IPv6 also requires known manual flags and infinite lifetimes.
/// Linux refuses primary IPv4 deletion with observed same-prefix secondary addresses.
/// Native shape checks happen before deletion and race other writers.
/// Windows deletion keys exclude prefix/origin; Linux submits local/address/prefix selectors. Caller must
/// coordinate writers and authorize the target; this is not an ownership proof or CAS.
/// No DHCP/profile changes, retry or rollback; acknowledgement is not a future-state guarantee.
pub fn removeInterfaceAddress(timeout: Duration, spec: &addressSpec) -> io::Result<addressReceipt> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid address operation timeout",
            )
        })?;
    validate(spec)?;
    #[cfg(target_os = "linux")]
    if let addressTarget::linux { interfaceIndex } = spec.target {
        crate::platform::linux::addressChanges::removeAddress(
            deadline,
            interfaceIndex,
            spec.address,
            spec.prefixLength,
        )?;
        return Ok(addressReceipt {
            requested: spec.clone(),
        });
    }
    #[cfg(windows)]
    if let addressTarget::windows { interfaceLuid } = spec.target {
        crate::platform::windows::addressChanges::removeAddress(
            deadline,
            interfaceLuid,
            spec.address,
            spec.prefixLength,
        )?;
        return Ok(addressReceipt {
            requested: spec.clone(),
        });
    }
    #[cfg(target_os = "macos")]
    if let addressTarget::macos { ref interfaceName } = spec.target {
        crate::platform::macos::addressChanges::removeAddress(
            deadline,
            interfaceName,
            spec.address,
            spec.prefixLength,
        )?;
        return Ok(addressReceipt {
            requested: spec.clone(),
        });
    }
    let _ = deadline;
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Native address removal not implemented for this target",
    ))
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn removalValidatesBeforeDispatch() {
        let spec = addressSpec {
            target: addressTarget::windows { interfaceLuid: 0 },
            address: "192.0.2.17".parse().unwrap(),
            prefixLength: 24,
        };
        assert_eq!(
            removeInterfaceAddress(Duration::from_secs(1), &spec)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        let spec = addressSpec {
            target: addressTarget::windows { interfaceLuid: 1 },
            ..spec
        };
        assert_eq!(
            removeInterfaceAddress(Duration::ZERO, &spec)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        #[cfg(not(windows))]
        assert_eq!(
            removeInterfaceAddress(Duration::from_secs(1), &spec)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
    }
    #[test]
    fn hostBitsAndBoundaries() {
        for (address, max) in [("192.0.2.17", 32), ("2001:db8::17", 128)] {
            let mut spec = addressSpec {
                target: addressTarget::linux { interfaceIndex: 1 },
                address: address.parse().unwrap(),
                prefixLength: 0,
            };
            for prefix in 0..=max {
                spec.prefixLength = prefix;
                validate(&spec).unwrap();
            }
            spec.prefixLength = max + 1;
            assert!(validate(&spec).is_err());
        }
        for address in ["0.0.0.0", "::", "224.0.0.1", "ff02::1", "255.255.255.255"] {
            assert!(
                validate(&addressSpec {
                    target: addressTarget::linux { interfaceIndex: 1 },
                    address: address.parse().unwrap(),
                    prefixLength: 0
                })
                .is_err()
            );
        }
    }
    #[test]
    fn invalidAndForeignTargetsNeverSubmit() {
        let mut spec = addressSpec {
            target: addressTarget::linux { interfaceIndex: 0 },
            address: "192.0.2.17".parse().unwrap(),
            prefixLength: 24,
        };
        assert_eq!(
            addInterfaceAddress(Duration::from_secs(1), &spec)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        spec.target = addressTarget::windows { interfaceLuid: 1 };
        assert_eq!(
            addInterfaceAddress(Duration::ZERO, &spec)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        #[cfg(not(windows))]
        assert_eq!(
            addInterfaceAddress(Duration::from_secs(1), &spec)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
        spec.target = addressTarget::macos {
            interfaceName: "bad\0name".into(),
        };
        assert!(validate(&spec).is_err());
    }
}
