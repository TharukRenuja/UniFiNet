//! Immutable flow decisions for native filter callbacks. This module installs no enforcement.
#![allow(non_snake_case, non_camel_case_types)]
use super::firewall::{subnetBlock, validateSubnetBlocks};
use crate::system::socketProtocol;
use std::{
    io,
    net::{IpAddr, SocketAddr},
};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum flowDirection {
    inbound,
    outbound,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum flowDecision {
    allow,
    block { ruleIndex: usize },
    insufficientEvidence,
    outOfScope,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct flowPolicyResult {
    pub revision: u64,
    pub decision: flowDecision,
}
/// Validated, bounded, immutable snapshot. The host owns authenticated publication, revision
/// ordering/revocation and native verdict delivery; keeping this value does not keep it current.
pub struct flowPolicy {
    revision: u64,
    rules: Vec<subnetBlock>,
}
impl flowPolicy {
    pub fn revision(&self) -> u64 {
        self.revision
    }
    /// Borrow validated endpoint rules for an explicitly chosen native controller/scope.
    /// This does not install rules or restore the host's application/native identity context.
    pub fn rules(&self) -> &[subnetBlock] {
        &self.rules
    }
    /// Copies at most256 canonical outbound destination/port/protocol block rules.
    /// A zero revision is reserved for unavailable policy and rejected. No native state changes.
    pub fn new(revision: u64, rules: &[subnetBlock]) -> io::Result<Self> {
        if revision == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Flow policy needs a nonzero revision",
            ));
        }
        validateSubnetBlocks(rules)?;
        Ok(Self {
            revision,
            rules: rules.to_vec(),
        })
    }
    /// Pure bounded evaluation; no network, allocation, DNS, file or IPC operation.
    /// Inbound is out of scope. Missing direction/endpoint/protocol, zero port or unspecified
    /// address is insufficient evidence, never an implicit allow. The host must choose how to
    /// defer/handle such a native flow. This does not re-evaluate already allowed native flows.
    /// Address families are exact; mapped IPv6 is not normalized. Rules have no interface scope.
    pub fn evaluate(
        &self,
        direction: Option<flowDirection>,
        destination: Option<SocketAddr>,
        protocol: Option<socketProtocol>,
    ) -> flowPolicyResult {
        let decision = match (direction, destination, protocol) {
            (Some(flowDirection::inbound), _, _) => flowDecision::outOfScope,
            (Some(flowDirection::outbound), Some(destination), Some(protocol))
                if destination.port() != 0 && !destination.ip().is_unspecified() =>
            {
                self.endpointDecision(destination.ip(), destination.port(), protocol)
            }
            _ => flowDecision::insufficientEvidence,
        };
        flowPolicyResult {
            revision: self.revision,
            decision,
        }
    }
    /// Explicit inbound evaluation: rules match the remote source prefix and LOCAL service port.
    /// Keep inbound policy in a separately authenticated/published scope from outbound policy;
    /// the existing record format does not carry a direction. No native controller is changed.
    /// Missing/unspecified endpoints, local port zero, multicast source or different IP families
    /// remain insufficient evidence. Remote source port is not a selector. No DNS, allocation,
    /// socket state, interface filtering or existing-flow re-evaluation is performed.
    pub fn evaluateInbound(
        &self,
        remoteAddress: Option<IpAddr>,
        localEndpoint: Option<SocketAddr>,
        protocol: Option<socketProtocol>,
    ) -> flowPolicyResult {
        let decision = match (remoteAddress, localEndpoint, protocol) {
            (Some(remote), Some(local), Some(protocol))
                if !remote.is_unspecified()
                    && !remote.is_multicast()
                    && !local.ip().is_unspecified()
                    && local.port() != 0
                    && remote.is_ipv4() == local.is_ipv4() =>
            {
                self.endpointDecision(remote, local.port(), protocol)
            }
            _ => flowDecision::insufficientEvidence,
        };
        flowPolicyResult {
            revision: self.revision,
            decision,
        }
    }
    fn endpointDecision(
        &self,
        address: IpAddr,
        port: u16,
        protocol: socketProtocol,
    ) -> flowDecision {
        self.rules
            .iter()
            .position(|rule| {
                rule.port == port && rule.protocol == protocol && contains(rule, address)
            })
            .map_or(flowDecision::allow, |ruleIndex| flowDecision::block {
                ruleIndex,
            })
    }
}
/// In-memory publication state for an authorized host; no authentication, persistence,
/// synchronization or native enforcement. A new instance resets its revision watermark.
/// Hold host synchronization through evaluation and coordinate native verdict delivery.
#[derive(Default)]
pub struct flowPolicyState {
    revision: u64,
    policy: Option<flowPolicy>,
}
impl flowPolicyState {
    #[cfg(all(feature = "hostPolicy", feature = "trafficObserve"))]
    pub(super) fn withdraw(&mut self) {
        self.policy = None;
    }
    /// Latest publication/revocation watermark, including when no policy is available.
    pub fn revision(&self) -> u64 {
        self.revision
    }
    /// Borrow the current policy; absence requires an explicit host decision, never allow.
    pub fn snapshot(&self) -> Option<&flowPolicy> {
        self.policy.as_ref()
    }
    /// Only a strictly newer validated snapshot can replace publication state.
    /// Rejection leaves the current policy and watermark unchanged.
    pub fn publish(&mut self, policy: flowPolicy) -> io::Result<()> {
        if policy.revision <= self.revision {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Flow policy revision is not newer",
            ));
        }
        self.revision = policy.revision;
        self.policy = Some(policy);
        Ok(())
    }
    /// Revoke at the current or a newer nonzero revision. Equal revision is idempotent and
    /// prevents delayed same-revision publication, even after reaching u64::MAX.
    /// A later regrant requires a strictly newer revision; existing native flows are unaffected.
    pub fn revoke(&mut self, revision: u64) -> io::Result<()> {
        if revision == 0 || revision < self.revision {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Flow policy revocation revision is stale or zero",
            ));
        }
        self.revision = revision;
        self.policy = None;
        Ok(())
    }
}
fn contains(rule: &subnetBlock, address: IpAddr) -> bool {
    match (rule.network, address) {
        (IpAddr::V4(network), IpAddr::V4(address)) => {
            let mask = u32::MAX
                .checked_shl(32 - u32::from(rule.prefixLength))
                .unwrap_or(0);
            u32::from(address) & mask == u32::from(network)
        }
        (IpAddr::V6(network), IpAddr::V6(address)) => {
            let mask = u128::MAX
                .checked_shl(128 - u32::from(rule.prefixLength))
                .unwrap_or(0);
            u128::from(address) & mask == u128::from(network)
        }
        _ => false,
    }
}

#[cfg(all(feature = "macosFilter", target_os = "macos"))]
pub use objc2_network_extension::{NEFilterFlow, NEFilterNewFlowVerdict};
/// Evaluates a native macOS10.15+ provider callback flow using bounded scalar metadata.
/// No DNS, app-token export, provider registration or policy installation. Nil/non-numeric/
/// unsupported endpoint evidence remains insufficient; legacy endpoint API is used for older OSes.
#[cfg(all(feature = "macosFilter", target_os = "macos"))]
pub fn evaluateMacosFlow(policy: &flowPolicy, flow: &NEFilterFlow) -> flowPolicyResult {
    crate::platform::macos::filter::evaluate(policy, flow)
}
/// Explicit inbound callback evaluation. Non-inbound flows are outOfScope; unknown direction
/// stays insufficient. Supply a policy authenticated for inbound source/local-port semantics.
#[cfg(all(feature = "macosFilter", target_os = "macos"))]
pub fn evaluateMacosInboundFlow(policy: &flowPolicy, flow: &NEFilterFlow) -> flowPolicyResult {
    crate::platform::macos::filter::evaluateInbound(policy, flow)
}
/// Converts only definite allow/block decisions. None requires the host's explicit native
/// deferral/out-of-scope policy; it must never be silently treated as an allow verdict.
#[cfg(all(feature = "macosFilter", target_os = "macos"))]
pub fn macosFlowVerdict(
    result: &flowPolicyResult,
) -> Option<objc2::rc::Retained<NEFilterNewFlowVerdict>> {
    crate::platform::macos::filter::verdict(result)
}

/// Explicit native new-flow fallback; this is a host policy choice, not missing-evidence inference.
#[cfg(feature = "macosFilter")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum macosFilterAction {
    allow,
    drop,
}
#[cfg(feature = "macosFilter")]
#[derive(Clone, Copy, Debug)]
pub struct macosFilterFallback {
    pub insufficientEvidence: macosFilterAction,
    pub outOfScope: macosFilterAction,
}
#[cfg(all(feature = "macosFilter", target_os = "macos"))]
pub use crate::platform::macos::provider::{
    macosFilterController, registerMacosFilterProvider, registerMacosManagedFilterProvider,
    startMacosFilterExtension,
};

#[cfg(feature = "macosFilter")]
#[path = "policy.rs"]
mod policy;
#[cfg(feature = "macosFilter")]
pub use policy::macosFilterPolicyUpdate;

#[path = "record.rs"]
mod record;

pub use record::flowPolicyUpdate;

#[cfg(feature = "policySeal")]
#[path = "sealed.rs"]
mod sealed;

#[cfg(feature = "hostPolicy")]
#[path = "approval.rs"]
mod approval;
#[cfg(feature = "hostPolicy")]
pub use approval::{policyApproval, policyTicket};

#[cfg(feature = "hostPolicy")]
#[path = "request.rs"]
mod request;
#[cfg(feature = "hostPolicy")]
pub use request::{policyRequest, policyRequestRevocation, policyRequestSession};
