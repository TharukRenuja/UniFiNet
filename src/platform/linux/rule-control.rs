//! Exact table-lookup rule selectors; callers serialize concurrent routing managers.
#![allow(non_snake_case)]
use crate::{
    control::routes::{routeAction, routingRuleSpec},
    system::{addressFamily, policy::ruleSnapshot},
};
use netlink_packet_core::{NLM_F_CREATE, NLM_F_EXCL};
use netlink_packet_route::{
    AddressFamily, RouteNetlinkMessage,
    route::RouteProtocol,
    rule::{RuleAction, RuleAttribute, RuleMessage},
};
use std::{io, time::Instant};
fn message(rule: &routingRuleSpec, action: routeAction) -> (RouteNetlinkMessage, u16) {
    let mut row = RuleMessage::default();
    row.header.family = if rule.source.address.is_ipv4() {
        AddressFamily::Inet
    } else {
        AddressFamily::Inet6
    };
    row.header.src_len = rule.source.prefixLength;
    row.header.dst_len = rule.destination.prefixLength;
    row.header.table = u8::try_from(rule.tableId).unwrap_or(0);
    row.header.action = RuleAction::ToTable;
    row.attributes = vec![
        RuleAttribute::Source(rule.source.address),
        RuleAttribute::Destination(rule.destination.address),
        RuleAttribute::Priority(rule.priority),
        RuleAttribute::Table(rule.tableId),
        RuleAttribute::Protocol(RouteProtocol::Static),
    ];
    match action {
        routeAction::add => (RouteNetlinkMessage::NewRule(row), NLM_F_CREATE | NLM_F_EXCL),
        routeAction::delete => (RouteNetlinkMessage::DelRule(row), 0),
    }
}
fn preflight(
    rule: &routingRuleSpec,
    action: routeAction,
    snapshot: &ruleSnapshot,
) -> io::Result<()> {
    if snapshot.truncated {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Incomplete routing rule preflight",
        ));
    }
    let mut candidates = snapshot
        .records
        .iter()
        .filter(|row| row.priority == Some(rule.priority));
    let first = candidates.next();
    if action == routeAction::add {
        return if first.is_none() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Routing rule priority is occupied",
            ))
        };
    }
    let row = first
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Routing rule priority absent"))?;
    if candidates.next().is_some()
        || row.source != rule.source
        || row.destination != rule.destination
        || row.tableId != rule.tableId
        || row.nativeAction != 1
        || row.nativeFlags != 0
        || row.typeOfService != 0
        || row.originProtocol != Some(4)
        || !row.unhandledAttributes.is_empty()
        || row.inputInterfaceName.is_some()
        || row.outputInterfaceName.is_some()
        || row.mark.is_some()
        || row.markMask.is_some()
        || row.tunnelId.is_some()
        || row.userIdRange.is_some()
        || row.ipProtocol.is_some()
        || row.sourcePortRange.is_some()
        || row.destinationPortRange.is_some()
        || row.gotoPriority.is_some()
        || row
            .suppressPrefixLength
            .is_some_and(|value| value != u32::MAX)
        || row
            .suppressInterfaceGroup
            .is_some_and(|value| value != u32::MAX)
        || row.layer3MasterDevice.unwrap_or(false)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Ambiguous or different routing rule selectors",
        ));
    }
    Ok(())
}
pub(crate) fn change(
    deadline: Instant,
    rule: &routingRuleSpec,
    action: routeAction,
) -> io::Result<()> {
    let family = if rule.source.address.is_ipv4() {
        addressFamily::ipv4
    } else {
        addressFamily::ipv6
    };
    let checked = super::listRoutingRules(family, deadline, 16384)
        .and_then(|snapshot| preflight(rule, action, &snapshot));
    crate::control::finishChange(deadline, checked, false, false)?;
    let (request, flags) = message(rule, action);
    super::configure::applyMessage(deadline, request, flags)
}

#[cfg(test)]
mod checks {
    use super::*;
    use crate::system::{policy::routingRule, routes::routePrefix};
    #[test]
    fn deletionRequiresOneCompleteExactRule() {
        let prefix = routePrefix {
            address: "192.0.2.0".parse().unwrap(),
            prefixLength: 24,
            scopeId: None,
        };
        let rule = routingRuleSpec {
            source: prefix.clone(),
            destination: prefix,
            priority: 31000,
            tableId: 70000,
        };
        let row = routingRule {
            source: rule.source.clone(),
            destination: rule.destination.clone(),
            priority: Some(rule.priority),
            tableId: rule.tableId,
            nativeAction: 1,
            nativeFlags: 0,
            typeOfService: 0,
            inputInterfaceName: None,
            outputInterfaceName: None,
            mark: None,
            markMask: None,
            tunnelId: None,
            userIdRange: None,
            ipProtocol: None,
            sourcePortRange: None,
            destinationPortRange: None,
            gotoPriority: None,
            suppressPrefixLength: Some(u32::MAX),
            suppressInterfaceGroup: None,
            layer3MasterDevice: None,
            originProtocol: Some(4),
            unhandledAttributes: vec![],
        };
        let mut snapshot = ruleSnapshot {
            provider: "fixture",
            family: addressFamily::ipv4,
            records: vec![row.clone()],
            truncated: false,
        };
        assert!(preflight(&rule, routeAction::delete, &snapshot).is_ok());
        assert_eq!(
            preflight(&rule, routeAction::add, &snapshot)
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        snapshot.truncated = true;
        assert!(preflight(&rule, routeAction::delete, &snapshot).is_err());
        assert!(preflight(&rule, routeAction::add, &snapshot).is_err());
        snapshot.truncated = false;
        snapshot.records.push(row.clone());
        assert!(preflight(&rule, routeAction::delete, &snapshot).is_err());
        let mut cases = Vec::new();
        let mut changed = row.clone();
        changed.tableId += 1;
        cases.push(changed);
        let mut changed = row.clone();
        changed.mark = Some(1);
        cases.push(changed);
        let mut changed = row.clone();
        changed.nativeFlags = 1;
        cases.push(changed);
        let mut changed = row.clone();
        changed.originProtocol = None;
        cases.push(changed);
        let mut changed = row.clone();
        changed.unhandledAttributes.push(42);
        cases.push(changed);
        let mut changed = row.clone();
        changed.suppressPrefixLength = Some(0);
        cases.push(changed);
        for changed in cases {
            snapshot.records = vec![changed];
            assert!(preflight(&rule, routeAction::delete, &snapshot).is_err());
        }
        snapshot.records.clear();
        assert!(preflight(&rule, routeAction::add, &snapshot).is_ok());
        assert_eq!(
            preflight(&rule, routeAction::delete, &snapshot)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        let (request, flags) = message(&rule, routeAction::add);
        assert_eq!(flags, NLM_F_CREATE | NLM_F_EXCL);
        let RouteNetlinkMessage::NewRule(encoded) = request else {
            panic!("Wrong operation")
        };
        assert_eq!(encoded.header.action, RuleAction::ToTable);
        assert_eq!(encoded.header.src_len, 24);
        assert!(encoded.attributes.contains(&RuleAttribute::Table(70000)));
        assert!(
            encoded
                .attributes
                .contains(&RuleAttribute::Protocol(RouteProtocol::Static))
        );
    }
}
