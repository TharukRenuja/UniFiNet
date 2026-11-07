//! Static single-path routes, exclusive creation and explicit native delete selectors.
#![allow(non_snake_case)]
use crate::control::routes::{routeAction, routeChangeContext, routeSpec};
use netlink_packet_core::{NLM_F_CREATE, NLM_F_EXCL};
use netlink_packet_route::{
    AddressFamily, RouteNetlinkMessage,
    route::{RouteAddress, RouteAttribute, RouteMessage, RouteProtocol, RouteScope, RouteType},
};
use std::{io, net::IpAddr, time::Instant};
fn address(value: IpAddr) -> RouteAddress {
    match value {
        IpAddr::V4(value) => RouteAddress::Inet(value),
        IpAddr::V6(value) => RouteAddress::Inet6(value),
    }
}
pub(crate) fn message(
    route: &routeSpec,
    action: routeAction,
) -> io::Result<(RouteNetlinkMessage, u16)> {
    let routeChangeContext::linux {
        interfaceIndex,
        tableId,
        priority,
    } = route.context
    else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Linux route context required",
        ));
    };
    let mut row = RouteMessage::default();
    row.header.address_family = if route.destination.is_ipv4() {
        AddressFamily::Inet
    } else {
        AddressFamily::Inet6
    };
    row.header.destination_prefix_length = route.prefixLength;
    row.header.table = u8::try_from(tableId).unwrap_or(0);
    row.header.protocol = RouteProtocol::Static;
    row.header.scope = if route.nextHop.is_some() {
        RouteScope::Universe
    } else {
        RouteScope::Link
    };
    row.header.kind = RouteType::Unicast;
    row.attributes
        .push(RouteAttribute::Destination(address(route.destination)));
    row.attributes.push(RouteAttribute::Oif(interfaceIndex));
    row.attributes.push(RouteAttribute::Priority(priority));
    row.attributes.push(RouteAttribute::Table(tableId));
    if let Some(gateway) = route.nextHop {
        row.attributes
            .push(RouteAttribute::Gateway(address(gateway)));
    }
    Ok(match action {
        routeAction::add => (
            RouteNetlinkMessage::NewRoute(row),
            NLM_F_CREATE | NLM_F_EXCL,
        ),
        routeAction::delete => (RouteNetlinkMessage::DelRoute(row), 0),
    })
}
pub(crate) fn changeRoute(
    deadline: Instant,
    route: &routeSpec,
    action: routeAction,
) -> io::Result<()> {
    if action == routeAction::delete {
        let family = if route.destination.is_ipv4() {
            crate::system::addressFamily::ipv4
        } else {
            crate::system::addressFamily::ipv6
        };
        let checked = super::routes::listRoutes(family, deadline, 16384)
            .and_then(|snapshot| verifyDelete(route, &snapshot));
        crate::control::finishChange(deadline, checked, false, false)?;
    }
    let (message, flags) = message(route, action)?;
    super::configure::applyMessage(deadline, message, flags)
}
// Native absent-gateway/multipath deletion can select more than the caller intends.
fn verifyDelete(
    route: &routeSpec,
    snapshot: &crate::system::routes::routeSnapshot,
) -> io::Result<()> {
    let routeChangeContext::linux {
        interfaceIndex,
        tableId,
        priority,
    } = route.context
    else {
        unreachable!()
    };
    if snapshot.truncated {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Incomplete native route preflight",
        ));
    }
    let candidates = snapshot
        .records
        .iter()
        .filter(|row| {
            row.destination.address == route.destination
                && row.destination.prefixLength == route.prefixLength
                && row.tableId == Some(tableId)
                && row.metric == Some(priority)
                && row.nativeProtocol == Some(4)
        })
        .collect::<Vec<_>>();
    if candidates.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Route preflight found no matching native key",
        ));
    }
    if candidates.len() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Ambiguous native route deletion",
        ));
    }
    let row = candidates[0];
    let expectedScope = if route.nextHop.is_some() {
        0
    } else if route.destination.is_ipv4() {
        253
    } else {
        0
    };
    let matches = row.source.is_none()
        && row.nativeKind == Some(1)
        && row.typeOfService.unwrap_or(0) == 0
        && row.nativeFlags.unwrap_or(0) == 0
        && row
            .unhandledAttributes
            .iter()
            .all(|id| [12, 20].contains(id))
        && row.nextHopId.is_none()
        && row.nextHops.is_empty()
        && row.nativeScope == Some(expectedScope)
        && row.directNextHop.as_ref().is_some_and(|hop| {
            hop.interfaceIndex == Some(interfaceIndex)
                && hop.gateway.as_ref().map(|value| value.address) == route.nextHop
        });
    if !matches {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Native route shape does not match a single-path selector",
        ));
    }
    Ok(())
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn exactStaticSelectorsAndExclusiveAddWithoutReplace() {
        for destination in [
            "198.51.100.0".parse().unwrap(),
            "2001:db8::".parse().unwrap(),
        ] {
            let route = routeSpec {
                destination,
                prefixLength: if destination.is_ipv4() { 24 } else { 64 },
                nextHop: None,
                context: routeChangeContext::linux {
                    interfaceIndex: 7,
                    tableId: 1000,
                    priority: 73,
                },
            };
            for action in [routeAction::add, routeAction::delete] {
                let (message, flags) = message(&route, action).unwrap();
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
                    _ => panic!("wrong route operation"),
                };
                assert_eq!(row.header.table, 0);
                assert_eq!(row.header.protocol, RouteProtocol::Static);
                assert_eq!(row.header.scope, RouteScope::Link);
                assert_eq!(row.header.kind, RouteType::Unicast);
                assert!(row.attributes.contains(&RouteAttribute::Table(1000)));
                assert!(row.attributes.contains(&RouteAttribute::Priority(73)));
                assert!(row.attributes.contains(&RouteAttribute::Oif(7)));
                assert_eq!(row.attributes.len(), 4);
            }
        }
    }
}

#[cfg(test)]
mod deleteChecks {
    use super::*;
    use crate::system::routes::{routeNextHop, routePrefix, routeRecord, routeSnapshot};
    #[test]
    fn incompleteAmbiguousMultipathAndUnknownShapesNeverPassPreflight() {
        let route = routeSpec {
            destination: "198.51.100.0".parse().unwrap(),
            prefixLength: 24,
            nextHop: None,
            context: routeChangeContext::linux {
                interfaceIndex: 7,
                tableId: 1000,
                priority: 73,
            },
        };
        let row = routeRecord {
            destination: routePrefix {
                address: route.destination,
                prefixLength: 24,
                scopeId: None,
            },
            source: None,
            preferredSource: None,
            tableId: Some(1000),
            metric: Some(73),
            nativeKind: Some(1),
            nativeProtocol: Some(4),
            nativeScope: Some(253),
            nativeFlags: Some(0),
            typeOfService: Some(0),
            nextHopId: None,
            directNextHop: Some(routeNextHop {
                interfaceIndex: Some(7),
                gateway: None,
                weight: None,
                nativeHops: None,
                nativeFlags: None,
                unhandledAttributes: Vec::new(),
            }),
            nextHops: Vec::new(),
            unhandledAttributes: vec![12, 20],
        };
        let snapshot = routeSnapshot {
            provider: "fixture",
            family: crate::system::addressFamily::ipv4,
            records: vec![row.clone()],
            truncated: false,
        };
        verifyDelete(&route, &snapshot).unwrap();
        let mut bad = snapshot.clone();
        bad.truncated = true;
        assert!(verifyDelete(&route, &bad).is_err());
        let mut bad = snapshot.clone();
        bad.records.push(row.clone());
        assert!(verifyDelete(&route, &bad).is_err());
        let mut bad = snapshot.clone();
        bad.records[0].nextHopId = Some(42);
        assert!(verifyDelete(&route, &bad).is_err());
        let mut bad = snapshot.clone();
        bad.records[0]
            .nextHops
            .push(row.directNextHop.clone().unwrap());
        assert!(verifyDelete(&route, &bad).is_err());
        let mut bad = snapshot.clone();
        bad.records[0].unhandledAttributes.push(21);
        assert!(verifyDelete(&route, &bad).is_err());
        let mut bad = snapshot.clone();
        bad.records[0].nativeFlags = Some(512);
        assert!(verifyDelete(&route, &bad).is_err());
        let mut bad = snapshot.clone();
        bad.records.clear();
        assert_eq!(
            verifyDelete(&route, &bad).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }
}
