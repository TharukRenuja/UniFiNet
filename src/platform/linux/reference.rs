//! Explicit static route references; never mutates next-hop objects.
#![allow(non_snake_case)]
use crate::{
    control::routes::{nextHopRouteSpec, routeAction},
    system::{addressFamily, routes::routeSnapshot},
};
use netlink_packet_core::{NLM_F_CREATE, NLM_F_EXCL};
use netlink_packet_route::{
    AddressFamily, RouteNetlinkMessage,
    route::{RouteAddress, RouteAttribute, RouteMessage, RouteProtocol, RouteScope, RouteType},
};
use std::{io, time::Instant};
fn family(route: &nextHopRouteSpec) -> addressFamily {
    if route.destination.address.is_ipv4() {
        addressFamily::ipv4
    } else {
        addressFamily::ipv6
    }
}
fn message(route: &nextHopRouteSpec, action: routeAction) -> (RouteNetlinkMessage, u16) {
    let mut row = RouteMessage::default();
    row.header.address_family = if route.destination.address.is_ipv4() {
        AddressFamily::Inet
    } else {
        AddressFamily::Inet6
    };
    row.header.destination_prefix_length = route.destination.prefixLength;
    row.header.table = u8::try_from(route.tableId).unwrap_or(0);
    row.header.protocol = RouteProtocol::Static;
    row.header.scope = RouteScope::Universe;
    row.header.kind = RouteType::Unicast;
    let destination = match route.destination.address {
        std::net::IpAddr::V4(value) => RouteAddress::Inet(value),
        std::net::IpAddr::V6(value) => RouteAddress::Inet6(value),
    };
    row.attributes = vec![
        RouteAttribute::Destination(destination),
        RouteAttribute::Table(route.tableId),
        RouteAttribute::Priority(route.priority),
        RouteAttribute::NhId(route.nextHopId),
    ];
    match action {
        routeAction::add => (
            RouteNetlinkMessage::NewRoute(row),
            NLM_F_CREATE | NLM_F_EXCL,
        ),
        routeAction::delete => (RouteNetlinkMessage::DelRoute(row), 0),
    }
}
fn verifyDelete(route: &nextHopRouteSpec, snapshot: &routeSnapshot) -> io::Result<()> {
    if snapshot.truncated || snapshot.family != family(route) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Incomplete next-hop route preflight",
        ));
    }
    let mut matches = snapshot.records.iter().filter(|row| {
        row.destination == route.destination
            && row.tableId == Some(route.tableId)
            && row.metric == Some(route.priority)
    });
    let row = matches
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Next-hop route not found"))?;
    if matches.next().is_some()
        || row.nativeProtocol != Some(4)
        || row.nativeKind != Some(1)
        || row.nativeScope != Some(0)
        || row.nativeFlags != Some(0)
        || row.typeOfService != Some(0)
        || row.source.is_some()
        || row.preferredSource.is_some()
        || row
            .directNextHop
            .as_ref()
            .is_some_and(|hop| !hop.unhandledAttributes.is_empty())
        || row
            .nextHops
            .iter()
            .any(|hop| !hop.unhandledAttributes.is_empty())
        || row.nextHopId != Some(route.nextHopId)
        || row
            .unhandledAttributes
            .iter()
            .any(|id| ![12, 20].contains(id))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Next-hop route selectors differ or are ambiguous",
        ));
    }
    Ok(())
}
pub(crate) fn change(
    deadline: Instant,
    route: &nextHopRouteSpec,
    action: routeAction,
) -> io::Result<()> {
    if action == routeAction::add {
        let result = super::nexthops::listNextHopObjects(deadline, 16384).and_then(|snapshot| {
            let graph = snapshot.resolve(route.nextHopId, 16384)?;
            if graph.truncated || !graph.missingIds.is_empty() || graph.objects.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Incomplete next-hop reference preflight",
                ));
            }
            if graph
                .objects
                .iter()
                .any(|row| row.blackhole || row.forwardingDatabase)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Unicast route needs non-blackhole, non-FDB next hops",
                ));
            }
            Ok(())
        });
        crate::control::finishChange(deadline, result, false, false)?;
    } else {
        let result = super::routes::listRoutes(family(route), deadline, 16384)
            .and_then(|snapshot| verifyDelete(route, &snapshot));
        crate::control::finishChange(deadline, result, false, false)?;
    }
    let (message, flags) = message(route, action);
    super::configure::applyMessage(deadline, message, flags)
}
#[cfg(test)]
mod checks {
    use super::*;
    use crate::system::routes::{routePrefix, routeRecord};
    fn fixture(ipv6: bool) -> nextHopRouteSpec {
        nextHopRouteSpec {
            destination: routePrefix {
                address: if ipv6 {
                    "2001:db8:42::"
                } else {
                    "198.51.100.0"
                }
                .parse()
                .unwrap(),
                prefixLength: if ipv6 { 64 } else { 24 },
                scopeId: None,
            },
            tableId: 70001,
            priority: 31001,
            nextHopId: 42,
        }
    }
    #[test]
    fn nativeReferenceMessagesNeverContainInlinePathsOrReplacement() {
        for ipv6 in [false, true] {
            let spec = fixture(ipv6);
            for action in [routeAction::add, routeAction::delete] {
                let (message, flags) = message(&spec, action);
                assert_eq!(
                    flags,
                    if action == routeAction::add {
                        NLM_F_CREATE | NLM_F_EXCL
                    } else {
                        0
                    }
                );
                let row = match message {
                    RouteNetlinkMessage::NewRoute(row) if action == routeAction::add => row,
                    RouteNetlinkMessage::DelRoute(row) if action == routeAction::delete => row,
                    _ => panic!("wrong operation"),
                };
                assert_eq!(row.header.scope, RouteScope::Universe);
                assert_eq!(row.header.protocol, RouteProtocol::Static);
                assert_eq!(row.header.kind, RouteType::Unicast);
                assert_eq!(row.header.table, 0);
                assert_eq!(row.attributes.len(), 4);
                assert!(row.attributes.contains(&RouteAttribute::NhId(42)));
                assert!(row.attributes.contains(&RouteAttribute::Table(70001)));
                assert!(row.attributes.contains(&RouteAttribute::Priority(31001)));
            }
        }
    }
    #[test]
    fn deletionRejectsIncompleteAmbiguousForeignAndUnknownRoutes() {
        for ipv6 in [false, true] {
            let spec = fixture(ipv6);
            let row = routeRecord {
                destination: spec.destination.clone(),
                source: None,
                preferredSource: None,
                tableId: Some(spec.tableId),
                metric: Some(spec.priority),
                nativeKind: Some(1),
                nativeProtocol: Some(4),
                nativeScope: Some(0),
                nativeFlags: Some(0),
                typeOfService: Some(0),
                nextHopId: Some(42),
                directNextHop: None,
                nextHops: Vec::new(),
                unhandledAttributes: vec![12, 20],
            };
            let snapshot = routeSnapshot {
                provider: "fixture",
                family: family(&spec),
                records: vec![row],
                truncated: false,
            };
            verifyDelete(&spec, &snapshot).unwrap();
            // Linux dumps compatible expanded paths even when the route is keyed by NH_ID.
            let mut projected = snapshot.clone();
            projected.records[0].directNextHop = Some(crate::system::routes::routeNextHop {
                interfaceIndex: Some(1),
                gateway: None,
                weight: None,
                nativeHops: None,
                nativeFlags: None,
                unhandledAttributes: Vec::new(),
            });
            verifyDelete(&spec, &projected).unwrap();
            let hop = projected.records[0].directNextHop.clone().unwrap();
            projected.records[0].nextHops.push(hop);
            verifyDelete(&spec, &projected).unwrap();
            projected.records[0].nextHops[0]
                .unhandledAttributes
                .push(99);
            assert!(verifyDelete(&spec, &projected).is_err());
            projected.records[0].nextHops.clear();
            projected.records[0]
                .directNextHop
                .as_mut()
                .unwrap()
                .unhandledAttributes
                .push(99);
            assert!(verifyDelete(&spec, &projected).is_err());
            for field in 0..12 {
                let mut bad = snapshot.clone();
                match field {
                    0 => bad.truncated = true,
                    1 => bad.records.push(bad.records[0].clone()),
                    2 => bad.records[0].nextHopId = Some(43),
                    3 => bad.records[0].nativeProtocol = Some(3),
                    4 => bad.records[0].nativeKind = Some(6),
                    5 => bad.records[0].nativeFlags = Some(1),
                    6 => bad.records[0].source = Some(spec.destination.clone()),
                    7 => bad.records[0].preferredSource = Some(spec.destination.address),
                    8 => bad.records[0].unhandledAttributes.push(99),
                    9 => bad.records[0].nativeScope = Some(253),
                    10 => bad.records[0].typeOfService = Some(1),
                    _ => bad.records.clear(),
                }
                assert!(verifyDelete(&spec, &bad).is_err(), "admitted field {field}");
            }
        }
    }
}
