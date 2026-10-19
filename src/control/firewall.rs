//! Transient outbound endpoint blocking. Not application identity or persistent firewall policy.
#![allow(non_snake_case, non_camel_case_types)]
use crate::system::socketProtocol;
use std::{io, net::IpAddr};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct endpointBlock {
    pub address: IpAddr,
    pub port: u16,
    pub protocol: socketProtocol,
}
/// Validates the entire replacement before native changes; an empty list removes this controller's blocks.
pub fn validateEndpointBlocks(rules: &[endpointBlock]) -> io::Result<()> {
    if rules.len() > 256 || rules.iter().any(|rule| rule.port == 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Endpoint blocks need ports 1..=65535 and at most 256 rules",
        ));
    }
    Ok(())
}
/// Opaque, thread-bound native control context. No raw privileged handle is exported.
/// Closing/dropping the context requests native transient-policy cleanup; persistent mode is not used.
/// Windows cleanup follows BFE session/rundown semantics; immediate cleanup is not runtime verified.
#[must_use]
pub struct endpointBlocker {
    #[cfg(target_os = "linux")]
    native: crate::platform::linux::firewall::nativeBlocker,
    #[cfg(target_os = "windows")]
    native: crate::platform::windows::firewall::nativeBlocker,
}
/// Creates a separate transient native controller (Linux: calling network namespace).
/// Linux requires control privilege, libnftables and owner-table support.
/// Windows uses a privileged non-impersonated local WFP dynamic session (native proof pending).
/// Does not elevate, request UI approval, install a service or adopt an existing table.
pub fn createTransientBlocker() -> io::Result<endpointBlocker> {
    #[cfg(target_os = "linux")]
    {
        Ok(endpointBlocker {
            native: crate::platform::linux::firewall::nativeBlocker::create()?,
        })
    }
    #[cfg(target_os = "windows")]
    {
        Ok(endpointBlocker {
            native: crate::platform::windows::firewall::nativeBlocker::create()?,
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Endpoint firewall backend is unavailable for this OS",
        ))
    }
}
impl endpointBlocker {
    /// Atomically replaces only this context's outbound IP/protocol/destination-port blocks.
    /// Linux scope is all processes in the creating network namespace. Windows uses native
    /// ALE outbound connection authorization, not a per-packet or per-app filter.
    /// Native reauthorization/compartment coverage differs; do not assume identical OS semantics.
    /// Native batch failure closes this controller and releases its blocks; create a fresh controller.
    /// Validation errors leave existing blocks intact. No global allow verdict is supplied.
    pub fn replace(&mut self, rules: &[endpointBlock]) -> io::Result<()> {
        validateEndpointBlocks(rules)?;
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        {
            self.native.replace(rules)
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Endpoint firewall backend is unavailable for this OS",
            ))
        }
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn validationIsUnprivilegedAndBounded() {
        let rule = endpointBlock {
            address: "127.0.0.1".parse().unwrap(),
            port: 443,
            protocol: socketProtocol::tcp,
        };
        validateEndpointBlocks(&[]).unwrap();
        validateEndpointBlocks(&[rule.clone()]).unwrap();
        let mut invalid = rule.clone();
        invalid.port = 0;
        assert!(validateEndpointBlocks(&[invalid]).is_err());
        assert!(validateEndpointBlocks(&vec![rule; 257]).is_err());
    }
}
