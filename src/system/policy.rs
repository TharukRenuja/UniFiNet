//! Routing-policy snapshots, distinct from route tables and actual forwarding lookups.
#![allow(non_snake_case, non_camel_case_types)]
use super::{addressFamily, routes::routePrefix, timeout::remaining};
use std::{
    io,
    ops::RangeInclusive,
    time::{Duration, Instant},
};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct routingRule {
    pub source: routePrefix,
    pub destination: routePrefix,
    pub priority: Option<u32>,
    pub tableId: u32,
    pub nativeAction: u8,
    pub nativeFlags: u32,
    pub typeOfService: u8,
    pub inputInterfaceName: Option<String>,
    pub outputInterfaceName: Option<String>,
    pub mark: Option<u32>,
    pub markMask: Option<u32>,
    pub tunnelId: Option<u64>,
    pub userIdRange: Option<RangeInclusive<u32>>,
    pub ipProtocol: Option<u8>,
    pub sourcePortRange: Option<RangeInclusive<u16>>,
    pub destinationPortRange: Option<RangeInclusive<u16>>,
    pub gotoPriority: Option<u32>,
    /// Raw native suppressors, including native all-ones unset values.
    pub suppressPrefixLength: Option<u32>,
    pub suppressInterfaceGroup: Option<u32>,
    pub layer3MasterDevice: Option<bool>,
    /// Protocol that installed this rule, separate from the packet IP protocol.
    pub originProtocol: Option<u8>,
    /// Native IDs whose semantics were not translated; not a complete rule evaluator.
    pub unhandledAttributes: Vec<u16>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ruleSnapshot {
    pub provider: &'static str,
    pub family: addressFamily,
    pub records: Vec<routingRule>,
    pub truncated: bool,
}
/// Reads visible policy rules in native order, preserving optional/unknown selectors.
/// Does not install rules, resolve goto/table references, or predict socket routing.
/// Query is synchronous with a cooperative deadline; native work can return late.
pub fn listRoutingRules(
    family: addressFamily,
    timeout: Duration,
    maxRecords: usize,
) -> io::Result<ruleSnapshot> {
    if timeout.is_zero() || maxRecords == 0 || maxRecords > 16384 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Policy query needs a nonzero timeout and 1..=16384 record limit",
        ));
    }
    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Policy deadline is not representable",
        )
    })?;
    remaining(deadline)?;
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::listRoutingRules(family, deadline, maxRecords)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = family;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Routing-policy snapshot backend unavailable for this OS",
        ))
    }
}
