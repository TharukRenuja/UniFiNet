//! Explicit route and next-hop changes. Native selectors are not ownership/lifetime handles.
#![allow(non_snake_case, non_camel_case_types)]
pub use super::networkChangeError as routeChangeError;
use std::{
    io,
    net::IpAddr,
    time::{Duration, Instant},
};
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum routeChangeContext {
    /// Current network namespace. Nonzero priority avoids Linux deletion wildcard semantics.
    linux {
        interfaceIndex: u32,
        tableId: u32,
        priority: u32,
    },
    /// Caller’s native compartment. Metric is a route offset; it is NOT a deletion key.
    windows { interfaceLuid: u64, metric: u32 },
    /// Runtime routing table. Scope is explicit; no Linux table/Windows metric emulation.
    macos {
        interfaceIndex: u32,
        interfaceScoped: bool,
    },
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct routeSpec {
    /// Canonical network prefix; host bits are rejected rather than silently masked.
    pub destination: IpAddr,
    pub prefixLength: u8,
    /// None is an on-link route, not a wildcard gateway selector.
    pub nextHop: Option<IpAddr>,
    pub context: routeChangeContext,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum routeAction {
    add,
    delete,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct routeChangeReceipt {
    pub route: routeSpec,
    pub action: routeAction,
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "Invalid route selector or noncanonical prefix",
    )
}
fn validatePrefix(address: IpAddr, prefixLength: u8) -> io::Result<()> {
    let (bits, width) = match address {
        IpAddr::V4(value) => (u128::from(u32::from(value)), 32),
        IpAddr::V6(value) => (u128::from(value), 128),
    };
    if u32::from(prefixLength) > width {
        return Err(invalid());
    }
    let hostBits = width - u32::from(prefixLength);
    let mask = if hostBits == 128 {
        u128::MAX
    } else {
        (1u128 << hostBits) - 1
    };
    if bits & mask != 0 {
        return Err(invalid());
    }
    Ok(())
}
pub(crate) fn validateRoute(route: &routeSpec) -> io::Result<()> {
    validatePrefix(route.destination, route.prefixLength)?;
    if let Some(gateway) = route.nextHop
        && (gateway.is_ipv4() != route.destination.is_ipv4()
            || gateway.is_unspecified()
            || gateway.is_multicast())
    {
        return Err(invalid());
    }
    match route.context {
        routeChangeContext::linux {
            interfaceIndex,
            tableId,
            priority,
        } => {
            if interfaceIndex == 0
                || interfaceIndex > i32::MAX as u32
                || tableId == 0
                || priority == 0
            {
                return Err(invalid());
            }
        }
        routeChangeContext::windows { interfaceLuid, .. } => {
            if interfaceLuid == 0 {
                return Err(invalid());
            }
        }
        routeChangeContext::macos {
            interfaceIndex,
            interfaceScoped,
        } => {
            if interfaceIndex == 0 || interfaceIndex > u16::MAX as u32 {
                return Err(invalid());
            }
            if matches!(route.destination, IpAddr::V6(value) if value.is_unicast_link_local() || (value.octets()[0] == 0xff && [1,2].contains(&(value.octets()[1] & 0xf))))
                && !interfaceScoped
            {
                return Err(invalid());
            }
        }
    }
    Ok(())
}
/// Request static single-path route creation or deletion using native keys.
/// No elevation, retries, persistence, flush, implicit interface creation or rollback.
/// Caller owns authorization and concurrent route-manager coordination. Receipt means
/// native acknowledgement only, not future state/reachability or exclusive ownership.
/// Windows delete uses prefix+next-hop+interface; metric is ignored by the native key.
/// Linux first requires a complete bounded snapshot with one matching supported route,
/// then sends explicit table/priority/static protocol/OIF and on-link or gateway scope.
/// This preflight cannot eliminate concurrent-writer races; host coordination is required.
/// Indices/LUIDs are not retained lifetimes. Expiry cannot retract an attempted change.
/// macOS uses an explicit interface scope and a guarded native routing-socket write.
/// Raw route/receipt Debug exposes addresses.
pub fn changeRoute(
    timeout: Duration,
    route: &routeSpec,
    action: routeAction,
) -> io::Result<routeChangeReceipt> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(invalid)?;
    validateRoute(route)?;
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    let _ = action;
    match route.context {
        routeChangeContext::linux { .. } => {
            #[cfg(target_os = "linux")]
            crate::platform::linux::changes::changeRoute(deadline, route, action)?;
            #[cfg(not(target_os = "linux"))]
            {
                let _ = deadline;
                return Err(unsupported());
            }
        }
        routeChangeContext::windows { .. } => {
            #[cfg(windows)]
            crate::platform::windows::changes::changeRoute(deadline, route, action)?;
            #[cfg(not(windows))]
            {
                let _ = deadline;
                return Err(unsupported());
            }
        }
        routeChangeContext::macos { .. } => {
            #[cfg(target_os = "macos")]
            crate::platform::macos::changes::changeRoute(deadline, route, action)?;
            #[cfg(not(target_os = "macos"))]
            {
                let _ = deadline;
                return Err(unsupported());
            }
        }
    }
    #[cfg(any(target_os = "linux", windows, target_os = "macos"))]
    return Ok(routeChangeReceipt {
        route: route.clone(),
        action,
    });
}
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "Route change context requires its native platform",
    )
}

/// One explicit inline Linux multipath member; weight is 1..=256.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct multipathMember {
    pub interfaceIndex: u32,
    pub gateway: Option<IpAddr>,
    pub weight: u16,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct multipathRouteSpec {
    pub destination: crate::system::routes::routePrefix,
    pub tableId: u32,
    pub priority: u32,
    /// 2..=256 distinct interface/gateway pairs in native member order.
    pub members: Vec<multipathMember>,
}
/// Exclusive static Linux inline-multipath creation or exact guarded deletion.
/// Complete snapshots reject occupied/ambiguous keys; add verifies native member readback.
/// IPv6 requires a gateway on every member. No cross-family gateways, native flags,
/// replacement, ownership, elevation or rollback.
/// Writers must be coordinated; snapshots are not atomic and acknowledgement is not forwarding.
/// Other OSes return Unsupported. Process exit does not remove installed routes.
pub fn changeMultipathRoute(
    timeout: Duration,
    route: &multipathRouteSpec,
    action: routeAction,
) -> io::Result<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(invalid)?;
    if route.destination.scopeId.is_some() || !(2..=256).contains(&route.members.len()) {
        return Err(invalid());
    }
    for (index, member) in route.members.iter().enumerate() {
        if !(1..=256).contains(&member.weight)
            || route.members[..index].iter().any(|old| {
                old.interfaceIndex == member.interfaceIndex && old.gateway == member.gateway
            })
        {
            return Err(invalid());
        }
        validateRoute(&routeSpec {
            destination: route.destination.address,
            prefixLength: route.destination.prefixLength,
            nextHop: member.gateway,
            context: routeChangeContext::linux {
                interfaceIndex: member.interfaceIndex,
                tableId: route.tableId,
                priority: route.priority,
            },
        })?;
    }
    #[cfg(target_os = "linux")]
    {
        if route.destination.address.is_ipv6()
            && route.members.iter().any(|member| member.gateway.is_none())
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Linux IPv6 inline multipath requires gateways",
            ));
        }
        crate::platform::linux::multipath::change(deadline, route, action)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (deadline, action);
        Err(unsupported())
    }
}

/// Explicit Linux source/destination table lookup. No marks, goto, UID or implicit selectors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct routingRuleSpec {
    pub source: crate::system::routes::routePrefix,
    pub destination: crate::system::routes::routePrefix,
    pub priority: u32,
    pub tableId: u32,
}
fn validateRule(rule: &routingRuleSpec) -> io::Result<()> {
    if rule.tableId == 0 {
        return Err(invalid());
    }
    validateRuleSelectors(rule)
}
fn validateRuleSelectors(rule: &routingRuleSpec) -> io::Result<()> {
    if rule.priority == 0
        || rule.source.address.is_ipv4() != rule.destination.address.is_ipv4()
        || rule.source.scopeId.is_some()
        || rule.destination.scopeId.is_some()
    {
        return Err(invalid());
    }
    validatePrefix(rule.source.address, rule.source.prefixLength)?;
    validatePrefix(rule.destination.address, rule.destination.prefixLength)
}
/// Add/delete a static Linux table-lookup rule in the current network namespace.
/// Requires native authorization and serialized writers. Complete bounded preflight rejects
/// occupied priorities on add and ambiguous/nonmatching selectors on delete; concurrent writers
/// can still race it. No ownership, auto cleanup, replacement, elevation or rollback is supplied.
/// Errors after submission can mean the change occurred; networkChangeError retains that phase.
/// Windows/macOS return Unsupported rather than emulating Linux rule semantics.
pub fn changeRoutingRule(
    timeout: Duration,
    rule: &routingRuleSpec,
    action: routeAction,
) -> io::Result<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(invalid)?;
    validateRule(rule)?;
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::ruleControl::change(deadline, rule, action)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (deadline, action);
        Err(unsupported())
    }
}

/// Add/delete a Linux table-lookup rule with an explicit canonical packet mark/mask.
/// Mask must be nonzero and mark may set only masked bits. Other selectors use routingRuleSpec.
/// Add preflight rejects occupied priority and verifies native selectors after ACK. Delete
/// requires exact mark AND mask, so an unmarked call cannot delete a marked rule.
/// Native namespace, writer coordination and error effects match changeRoutingRule; this
/// does not mark packets, infer application identity, install routes or guarantee forwarding.
/// Other OSes return Unsupported. No automatic ownership, elevation, rollback or cleanup.
pub fn changeMarkedRoutingRule(
    timeout: Duration,
    rule: &routingRuleSpec,
    mark: u32,
    mask: u32,
    action: routeAction,
) -> io::Result<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(invalid)?;
    validateRule(rule)?;
    if mask == 0 || mark & !mask != 0 {
        return Err(invalid());
    }
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::ruleControl::changeMarked(deadline, rule, mark, mask, action)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (deadline, action);
        Err(unsupported())
    }
}

/// Linux source/destination forward jump to a later rule priority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct gotoRuleSpec {
    pub source: crate::system::routes::routePrefix,
    pub destination: crate::system::routes::routePrefix,
    pub priority: u32,
    pub targetPriority: u32,
}
/// Add/delete a Linux goto rule. Add requires one existing target and a free priority.
/// Delete requires exact selectors; a missing target does not prevent explicit cleanup.
/// Add verifies native readback. Writers must be serialized; no atomic ownership, forwarding,
/// elevation, persistence or automatic cleanup is promised. Other OSes return Unsupported.
pub fn changeGotoRoutingRule(
    timeout: Duration,
    rule: &gotoRuleSpec,
    action: routeAction,
) -> io::Result<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(invalid)?;
    let selectors = routingRuleSpec {
        source: rule.source.clone(),
        destination: rule.destination.clone(),
        priority: rule.priority,
        tableId: 0,
    };
    validateRuleSelectors(&selectors)?;
    if rule.targetPriority <= rule.priority {
        return Err(invalid());
    }
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::ruleControl::changeGoto(
            deadline,
            &selectors,
            rule.targetPriority,
            action,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (deadline, action);
        Err(unsupported())
    }
}

/// Linux static unicast route referring to an existing native next-hop object/group ID.
/// IDs are namespace-local mutable references, not retained objects or ownership proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct nextHopRouteSpec {
    pub destination: crate::system::routes::routePrefix,
    pub tableId: u32,
    pub priority: u32,
    pub nextHopId: u32,
}
/// Add exclusively or delete one matching static next-hop-reference route on Linux.
/// No inline gateway/interface, object creation/deletion, group expansion or replacement.
/// Add requires a complete existing reference graph; blackhole/FDB objects reject before
/// submission. Native compatibility path projections are retained, never sent as inline keys.
/// Deletion requires a complete bounded snapshot with one exact supported match; callers
/// must coordinate other writers because snapshots and mutable native IDs can race.
/// Native authorization is required. No elevation, retries, rollback or persistent ownership.
/// Changes can interrupt traffic. Acknowledgement is not reachability or completed convergence;
/// networkChangeError preserves possibly-applied submission/acknowledgement phases.
/// Windows/macOS return Unsupported; raw Debug exposes the route prefix.
pub fn changeNextHopRoute(
    timeout: Duration,
    route: &nextHopRouteSpec,
    action: routeAction,
) -> io::Result<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(invalid)?;
    if route.tableId == 0
        || route.priority == 0
        || route.nextHopId == 0
        || route.destination.scopeId.is_some()
    {
        return Err(invalid());
    }
    validatePrefix(route.destination.address, route.destination.prefixLength)?;
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::reference::change(deadline, route, action)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (deadline, action);
        Err(unsupported())
    }
}

/// Explicit Linux single-path next-hop object, with static protocol and no special flags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct nextHopSpec {
    pub id: u32,
    pub family: crate::system::addressFamily,
    pub interfaceIndex: u32,
    pub gateway: Option<IpAddr>,
}
/// Create exclusively or delete an exact, unreferenced Linux next-hop object.
/// Delete preflight requires complete object and IPv4/IPv6 route snapshots, rejects group/route
/// references and unsupported attributes. Concurrent managers can race these separate reads:
/// coordinate writers; native deletion can otherwise remove dependent routes/groups.
/// No replacement, group/blackhole/FDB/encapsulation control, persistence, retry or elevation.
/// IDs/interfaces are not ownership or lifetime capabilities. Native errors preserve possibly-
/// applied submission phases. Windows/macOS are Unsupported. Debug exposes gateway metadata.
pub fn changeNextHopObject(
    timeout: Duration,
    spec: &nextHopSpec,
    action: routeAction,
) -> io::Result<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(invalid)?;
    if spec.id == 0 || spec.interfaceIndex == 0 || spec.interfaceIndex > i32::MAX as u32 {
        return Err(invalid());
    }
    if let Some(gateway) = spec.gateway
        && (gateway.is_ipv4() != (spec.family == crate::system::addressFamily::ipv4)
            || gateway.is_unspecified()
            || gateway.is_multicast())
    {
        return Err(invalid());
    }
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::objects::change(deadline, spec, action)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (deadline, action);
        Err(unsupported())
    }
}

/// One Linux hash-threshold next-hop group member. Weight is1..=65535, not a raw byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct nextHopGroupMember {
    pub id: u32,
    pub weight: u16,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct nextHopGroupSpec {
    pub id: u32,
    pub members: Vec<nextHopGroupMember>,
}
/// Create exclusively or delete an exact unreferenced static Linux hash-threshold group.
/// Members must be distinct existing single-path non-blackhole/non-FDB objects, at most4096.
/// Add reads back native member order/weights; wide weights need the native reserved-zero
/// capability flag. A readback failure follows acknowledged creation and does not roll it back.
/// Delete rejects route/group references using complete bounded snapshots. Coordinate writers:
/// mutable IDs and separate snapshots cannot provide atomic lifetime/ownership guarantees.
/// No resilient groups, replace/member-update, retry, persistence or elevation. Windows/macOS
/// return Unsupported. Native error phases preserve possibly-applied work; never retry blindly.
pub fn changeNextHopGroup(
    timeout: Duration,
    spec: &nextHopGroupSpec,
    action: routeAction,
) -> io::Result<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(invalid)?;
    validateGroup(spec)?;
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::groups::change(deadline, spec, action)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (deadline, action);
        Err(unsupported())
    }
}

/// Replace an exact expected static hash-threshold group at the SAME native ID.
/// Validates the complete expected group and replacement's existing single-path members,
/// submits REPLACE without CREATE, then verifies order/weights. Existing routes can be
/// affected immediately. Serialize all writers: preflight is not a kernel compare-and-swap
/// or lifetime/ownership guarantee. Errors after submission may leave changed forwarding;
/// no automatic rollback/retry/elevation. Resilient groups and other OSes are unsupported.
pub fn replaceNextHopGroup(
    timeout: Duration,
    expected: &nextHopGroupSpec,
    replacement: &nextHopGroupSpec,
) -> io::Result<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(invalid)?;
    validateGroup(expected)?;
    validateGroup(replacement)?;
    if expected.id != replacement.id {
        return Err(invalid());
    }
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::groups::replace(deadline, expected, replacement)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = deadline;
        Err(unsupported())
    }
}

fn validateGroup(spec: &nextHopGroupSpec) -> io::Result<()> {
    if spec.id == 0 || spec.members.is_empty() || spec.members.len() > 4096 {
        return Err(invalid());
    }
    let mut ids = std::collections::BTreeSet::new();
    for member in &spec.members {
        if member.id == 0 || member.id == spec.id || member.weight == 0 || !ids.insert(member.id) {
            return Err(invalid());
        }
    }
    Ok(())
}

/// Linux resilient-group parameters in native clock_t units, not milliseconds or kernel jiffies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct resilientNextHopOptions {
    pub bucketCount: u16,
    pub idleTimerClockTicks: u32,
    /// Zero permits indefinite imbalance while buckets remain busy.
    pub unbalancedTimerClockTicks: u32,
}
/// Exclusive static resilient-group create or exact unreferenced delete.
/// Shares member, ownership/race, readback and error-phase rules with changeNextHopGroup.
/// Bucket count must be nonzero; all timer values are explicit native units. No clock-rate
/// conversion, bucket migration, live update, hardware-offload or forwarding-ratio guarantee.
/// Native normalization/rounding can fail readback AFTER acknowledgement; no rollback/retry.
/// Dynamic unbalanced time is observation only, never compared as configuration.
pub fn changeResilientNextHopGroup(
    timeout: Duration,
    spec: &nextHopGroupSpec,
    options: &resilientNextHopOptions,
    action: routeAction,
) -> io::Result<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(invalid)?;
    validateGroup(spec)?;
    if options.bucketCount == 0 {
        return Err(invalid());
    }
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::groups::changeResilient(deadline, spec, options, action)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (deadline, action);
        Err(unsupported())
    }
}

/// Replace an exact expected resilient group, keeping its native ID and bucket count.
/// Member weights/order and both timers are explicit; configuration is reread after ACK.
/// The kernel manages bucket reassignment: no per-flow affinity, immediate balancing or
/// hardware-offload guarantee. Preflight is not an atomic compare-and-swap; serialize writers.
/// Error effect phases, lack of rollback/retry and permission ownership match replaceNextHopGroup.
/// Windows/macOS are Unsupported. Timer units are native clock_t, not milliseconds.
pub fn replaceResilientNextHopGroup(
    timeout: Duration,
    expected: &nextHopGroupSpec,
    expectedOptions: &resilientNextHopOptions,
    replacement: &nextHopGroupSpec,
    replacementOptions: &resilientNextHopOptions,
) -> io::Result<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(invalid)?;
    validateGroup(expected)?;
    validateGroup(replacement)?;
    if expected.id != replacement.id
        || expectedOptions.bucketCount == 0
        || expectedOptions.bucketCount != replacementOptions.bucketCount
    {
        return Err(invalid());
    }
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::groups::replaceResilient(
            deadline,
            expected,
            expectedOptions,
            replacement,
            replacementOptions,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = deadline;
        Err(unsupported())
    }
}
