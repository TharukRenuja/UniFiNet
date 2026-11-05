//! Transient endpoint/subnet blocking with explicit native direction scopes.
#![allow(non_snake_case, non_camel_case_types)]
use crate::system::socketProtocol;
use std::{io, net::IpAddr};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct endpointBlock {
    pub address: IpAddr,
    pub port: u16,
    pub protocol: socketProtocol,
}
/// Canonical destination subnet/port for outbound controllers. The separate inbound controller
/// explicitly interprets network as remote source and port as local destination service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct subnetBlock {
    pub network: IpAddr,
    pub prefixLength: u8,
    pub port: u16,
    pub protocol: socketProtocol,
}
impl From<&endpointBlock> for subnetBlock {
    fn from(rule: &endpointBlock) -> Self {
        Self {
            network: rule.address,
            prefixLength: if rule.address.is_ipv4() { 32 } else { 128 },
            port: rule.port,
            protocol: rule.protocol,
        }
    }
}
/// Rejects host bits rather than silently widening an endpoint to a network.
pub fn validateSubnetBlocks(rules: &[subnetBlock]) -> io::Result<()> {
    if rules.len() > 256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "At most 256 subnet blocks are permitted",
        ));
    }
    for rule in rules {
        let (value, width) = match rule.network {
            IpAddr::V4(address) => (u128::from(u32::from(address)), 32u32),
            IpAddr::V6(address) => (u128::from(address), 128u32),
        };
        if rule.port == 0 || u32::from(rule.prefixLength) > width {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid subnet prefix or destination port",
            ));
        }
        let bits = width - u32::from(rule.prefixLength);
        let hostMask = if bits == 128 {
            u128::MAX
        } else {
            (1u128 << bits) - 1
        };
        if value & hostMask != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Subnet address contains nonzero host bits",
            ));
        }
    }
    Ok(())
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
        let rules: Vec<_> = rules.iter().map(subnetBlock::from).collect();
        self.replaceSubnets(&rules)
    }
    /// Replaces this controller's entire block set with canonical destination subnets.
    /// /0 explicitly covers every address in that family; host prefixes preserve exact-address rules.
    /// Validation leaves existing policy intact. Native scope, cleanup and failure semantics match replace.
    pub fn replaceSubnets(&mut self, rules: &[subnetBlock]) -> io::Result<()> {
        validateSubnetBlocks(rules)?;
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
    fn canonicalSubnetValidationPreservesHostAndFamilyBoundaries() {
        for (network, prefix, valid) in [
            ("0.0.0.0", 0, true),
            ("192.0.2.0", 24, true),
            ("192.0.2.1", 24, false),
            ("192.0.2.0", 23, true),
            ("192.0.2.0", 22, false),
            ("192.0.2.1", 32, true),
            ("192.0.2.0", 33, false),
            ("::", 0, true),
            ("::1", 0, false),
            ("2001:db8::", 64, true),
            ("2001:db8::1", 64, false),
            ("::", 127, true),
            ("::1", 128, true),
            ("::", 129, false),
        ] {
            let rule = subnetBlock {
                network: network.parse().unwrap(),
                prefixLength: prefix,
                port: 65535,
                protocol: socketProtocol::udp,
            };
            assert_eq!(
                validateSubnetBlocks(std::slice::from_ref(&rule)).is_ok(),
                valid
            );
            if valid {
                let mut invalid = rule.clone();
                invalid.port = 0;
                assert!(validateSubnetBlocks(&[rule, invalid]).is_err());
            }
        }
        let endpoint = endpointBlock {
            address: "127.0.0.1".parse().unwrap(),
            port: 443,
            protocol: socketProtocol::tcp,
        };
        let host = subnetBlock::from(&endpoint);
        assert_eq!(host.network, endpoint.address);
        assert_eq!(host.prefixLength, 32);
        assert!(validateSubnetBlocks(&vec![host; 257]).is_err());
        validateSubnetBlocks(&[]).unwrap();
    }
    #[test]
    fn validationIsUnprivilegedAndBounded() {
        let rule = endpointBlock {
            address: "127.0.0.1".parse().unwrap(),
            port: 443,
            protocol: socketProtocol::tcp,
        };
        validateEndpointBlocks(&[]).unwrap();
        validateEndpointBlocks(std::slice::from_ref(&rule)).unwrap();
        let mut invalid = rule.clone();
        invalid.port = 0;
        assert!(validateEndpointBlocks(&[invalid]).is_err());
        assert!(validateEndpointBlocks(&vec![rule; 257]).is_err());
    }
}

/// Independent exact outbound endpoint budget in native packet-length bytes, not payload bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct endpointQuota {
    pub endpoint: endpointBlock,
    pub budgetBytes: u64,
}
/// Reject duplicate selectors, invalid ports and budgets before any native change.
pub fn validateEndpointQuotas(rules: &[endpointQuota]) -> io::Result<()> {
    if rules.len() > 256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "At most256 quotas",
        ));
    }
    for (index, rule) in rules.iter().enumerate() {
        if rule.endpoint.port == 0
            || rule.budgetBytes == 0
            || rule.budgetBytes > i64::MAX as u64
            || rules[..index]
                .iter()
                .any(|prior| prior.endpoint == rule.endpoint)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid or duplicate endpoint quota",
            ));
        }
    }
    Ok(())
}
impl endpointBlocker {
    /// Replace this controller's entire policy with fresh independent endpoint quotas.
    /// Every successful replacement resets consumption. Native failure closes the controller
    /// and releases its policy (fail open). No persistent, monthly or per-process guarantee.
    /// Linux only; equality/packet accounting follows native quota semantics.
    pub fn replaceQuotas(&mut self, rules: &[endpointQuota]) -> io::Result<()> {
        validateEndpointQuotas(rules)?;
        #[cfg(target_os = "linux")]
        {
            self.native.replaceQuotas(rules)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Native endpoint quotas unavailable",
            ))
        }
    }
}
#[cfg(test)]
mod quotaChecks {
    use super::*;
    #[test]
    fn budgetsAndDuplicates() {
        let row = endpointQuota {
            endpoint: endpointBlock {
                address: "127.0.0.1".parse().unwrap(),
                port: 1,
                protocol: socketProtocol::udp,
            },
            budgetBytes: 1,
        };
        validateEndpointQuotas(std::slice::from_ref(&row)).unwrap();
        assert!(validateEndpointQuotas(&[row.clone(), row.clone()]).is_err());
        for budget in [0, u64::MAX] {
            assert!(
                validateEndpointQuotas(&[endpointQuota {
                    budgetBytes: budget,
                    ..row.clone()
                }])
                .is_err()
            );
        }
    }
}

/// Readback of one installed endpoint quota with its native packet-byte consumption.
/// The snapshot is bounded and not atomic across simultaneous packets; this is native
/// quota-counter state at read time, not billing-grade accounting or persistence.
#[derive(Clone, Debug, PartialEq, Eq)]
/// Linux native consumption saturates at the budget when exhausted; it does not count
/// subsequent matched/dropped bytes or quantify overshoot beyond that budget.
pub struct quotaUsage {
    pub endpoint: endpointBlock,
    pub budgetBytes: u64,
    pub usedBytes: u64,
}
impl endpointBlocker {
    /// Returns native consumption for every installed quota of this controller, in
    /// install order. Always validates the calling network namespace and a live native
    /// context first, then reads only this controller's owned owner-table through the
    /// same libnftables context. Linux only; other OS is Unsupported. Readback retains
    /// the last successful replaceQuotas set, clears it after any successful non-quota
    /// replacement (generic blocks, socket UID, cgroup), and rejects native rules that
    /// no longer match. An initially empty policy returns an empty list only after the
    /// live readback confirms no installed quota rules; zeros are never inferred from
    /// missing native statements. Native read failures keep kernel blocks and this
    /// controller usable (unlike failing replacement batches, which close the context);
    /// detailed native diagnostics are retained without printing the whole table.
    /// libnftables builds its full native output in library memory before the bounded
    /// 1MiB readback copy. The snapshot is not atomic and usage resets on replacement.
    /// A nonempty non-quota policy returns InvalidInput. Native usage saturates at its budget;
    /// it is not a total attempted/blocked-traffic counter.
    pub fn listQuotas(&mut self) -> io::Result<Vec<quotaUsage>> {
        #[cfg(target_os = "linux")]
        {
            self.native.listQuotas()
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Native endpoint quotas unavailable",
            ))
        }
    }
}

#[cfg(windows)]
pub use crate::platform::windows::application::{
    resolveWindowsApplication, windowsApplicationIdentity,
};

#[cfg(windows)]
impl endpointBlocker {
    /// Replace this controller's rules with endpoint/subnet blocks scoped to one native app ID.
    /// Path-derived identity is not a signer/hash or retained file lifetime. Native ALE semantics
    /// and fail-open dynamic-session cleanup match replaceSubnets; no global application block.
    pub fn replaceForWindowsApplication(
        &mut self,
        application: &windowsApplicationIdentity,
        rules: &[subnetBlock],
    ) -> io::Result<()> {
        validateSubnetBlocks(rules)?;
        self.native.replaceApplication(rules, application)
    }
}

#[cfg(target_os = "linux")]
impl endpointBlocker {
    /// Replace this controller's blocks scoped to native originating-socket UID.
    /// Not executable/PID identity or necessarily the sending task's current UID.
    /// UID interpretation follows native nftables/network/user-namespace mappings.
    pub fn replaceForLinuxSocketUid(
        &mut self,
        nativeUid: u32,
        rules: &[subnetBlock],
    ) -> io::Result<()> {
        validateSubnetBlocks(rules)?;
        if nativeUid == u32::MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid native socket UID",
            ));
        }
        self.native.replaceSocketUid(nativeUid, rules)
    }
}

#[cfg(target_os = "linux")]
impl endpointBlocker {
    /// Atomically replace this controller's blocks for socket cgroupv2 membership at the
    /// given relative path under /sys/fs/cgroup, including descendant socket cgroups.
    /// Level is the path's component count (1..255); root scope and non-simple paths are rejected.
    /// Host must keep the cgroup namespace aligned with its cgroup mount and control the tree
    /// lifecycle. First cgroup use pins the namespace; later changes deny without replacing rules.
    /// Resolves a native cgroup ID when submitted; not a durable path binding or executable identity.
    /// Moving a process does not reassign existing sockets; shared/transferred sockets retain
    /// native socket membership. No process/cgroup move, directory creation or auto-elevation.
    /// Validation preserves prior policy; native failure closes this transient controller as in replace.
    pub fn replaceForLinuxSocketCgroup(
        &mut self,
        relativePath: &str,
        rules: &[subnetBlock],
    ) -> io::Result<()> {
        validateSubnetBlocks(rules)?;
        self.native.replaceSocketCgroup(relativePath, rules)
    }
}

impl endpointBlocker {
    /// Linux-only complete replacement with a newly committed reservation lease.
    /// Zero allowances remain unconditional drops. Host owns durable epoch/revision validation
    /// and must quiesce previous leases first; this raw installer does not prevent replay.
    /// Native failure closes the transient scope (fail open). listQuotas rejects lease mode.
    pub fn replaceLease(&mut self, lease: &super::quotaLedger::quotaLease) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.native.replaceLease(lease)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = lease;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Native reservation lease installation unavailable",
            ))
        }
    }
}

/// Separate transient inbound source-subnet/local-service controller. Drop requests native cleanup.
/// No outbound/application/quota methods are exposed on this type.
#[must_use]
pub struct inboundBlocker {
    #[cfg(target_os = "linux")]
    native: crate::platform::linux::firewall::nativeBlocker,
    #[cfg(target_os = "windows")]
    native: crate::platform::windows::firewall::nativeBlocker,
}
/// Creates an empty dedicated inbound controller. Linux uses the current namespace's input
/// hook; Windows uses a non-impersonated WFP dynamic session. No elevation or persistent mode.
/// Other OSes return Unsupported. Keep the controller alive while blocks are required.
pub fn createTransientInboundBlocker() -> io::Result<inboundBlocker> {
    #[cfg(target_os = "linux")]
    {
        Ok(inboundBlocker {
            native: crate::platform::linux::firewall::nativeBlocker::createInbound()?,
        })
    }
    #[cfg(target_os = "windows")]
    {
        Ok(inboundBlocker {
            native: crate::platform::windows::firewall::nativeBlocker::create()?,
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Native inbound firewall backend is unavailable",
        ))
    }
}
impl inboundBlocker {
    /// Replaces this controller's entire REMOTE source-prefix/LOCAL destination-port block set.
    /// Validates all rules before mutation; empty removes only these blocks. No app/interface scope.
    /// Linux input packets (including existing flows/loopback) and Windows ALE receive/accept
    /// authorization are different native contracts, not equivalent per-packet enforcement.
    /// Native failure closes the owned context, potentially removing its earlier blocks;
    /// do not assume rollback/fail-closed continuity. Windows rundown/runtime remain unqualified.
    pub fn replaceSourceSubnets(&mut self, rules: &[subnetBlock]) -> io::Result<()> {
        validateSubnetBlocks(rules)?;
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        {
            self.native.replaceInbound(rules)
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Native inbound firewall backend is unavailable",
            ))
        }
    }
}
