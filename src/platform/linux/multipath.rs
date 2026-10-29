//! Inline static multipath; caller coordinates all native writers.
#![allow(non_snake_case)]
use crate::{
    control::routes::{multipathRouteSpec, routeAction, routeChangeContext, routeSpec},
    system::{addressFamily, routes::routeSnapshot},
};
use netlink_packet_route::{
    RouteNetlinkMessage,
    route::{RouteAddress, RouteAttribute, RouteNextHop, RouteScope},
};
use std::{io, net::IpAddr, time::Instant};
fn message(
    route: &multipathRouteSpec,
    action: routeAction,
) -> io::Result<(RouteNetlinkMessage, u16)> {
    let first = &route.members[0];
    let spec = routeSpec {
        destination: route.destination.address,
        prefixLength: route.destination.prefixLength,
        nextHop: first.gateway,
        context: routeChangeContext::linux {
            interfaceIndex: first.interfaceIndex,
            tableId: route.tableId,
            priority: route.priority,
        },
    };
    let (mut request, flags) = super::changes::message(&spec, action)?;
    let row = match &mut request {
        RouteNetlinkMessage::NewRoute(row) | RouteNetlinkMessage::DelRoute(row) => row,
        _ => unreachable!(),
    };
    row.header.scope = if route.members.iter().any(|member| member.gateway.is_some()) {
        RouteScope::Universe
    } else {
        RouteScope::Link
    };
    row.attributes
        .retain(|value| !matches!(value, RouteAttribute::Oif(_) | RouteAttribute::Gateway(_)));
    row.attributes.push(RouteAttribute::MultiPath(
        route
            .members
            .iter()
            .map(|member| {
                let mut hop = RouteNextHop::default();
                hop.interface_index = member.interfaceIndex;
                hop.hops = (member.weight - 1) as u8;
                if let Some(gateway) = member.gateway {
                    hop.attributes.push(RouteAttribute::Gateway(match gateway {
                        IpAddr::V4(value) => RouteAddress::Inet(value),
                        IpAddr::V6(value) => RouteAddress::Inet6(value),
                    }));
                }
                hop
            })
            .collect(),
    ));
    Ok((request, flags))
}
fn preflight(
    route: &multipathRouteSpec,
    snapshot: &routeSnapshot,
    action: routeAction,
) -> io::Result<()> {
    if snapshot.truncated {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Incomplete multipath snapshot",
        ));
    }
    let mut rows = snapshot.records.iter().filter(|row| {
        row.destination == route.destination
            && row.tableId == Some(route.tableId)
            && row.metric == Some(route.priority)
    });
    let first = rows.next();
    if action == routeAction::add {
        return if first.is_none() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Route key is occupied",
            ))
        };
    }
    let row =
        first.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Multipath route absent"))?;
    let expectedScope = if route.destination.address.is_ipv6()
        || route.members.iter().any(|member| member.gateway.is_some())
    {
        0
    } else {
        253
    };
    if rows.next().is_some()
        || row.source.is_some()
        || row.preferredSource.is_some()
        || row.nativeKind != Some(1)
        || row.nativeProtocol != Some(4)
        || row.nativeScope != Some(expectedScope)
        || row.nativeFlags != Some(0)
        || row.typeOfService != Some(0)
        || row.nextHopId.is_some()
        || row.directNextHop.is_some()
        || row
            .unhandledAttributes
            .iter()
            .any(|id| ![12, 20].contains(id))
        || row.nextHops.len() != route.members.len()
        || row
            .nextHops
            .iter()
            .zip(&route.members)
            .any(|(hop, member)| {
                hop.interfaceIndex != Some(member.interfaceIndex)
                    || hop
                        .gateway
                        .as_ref()
                        .map(|value| (value.address, value.scopeId))
                        != member.gateway.map(|value| (value, None))
                    || hop.weight != Some(member.weight)
                    || hop.nativeHops != Some((member.weight - 1) as u8)
                    || hop.nativeFlags != Some(0)
                    || !hop.unhandledAttributes.is_empty()
            })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Ambiguous or different multipath route shape",
        ));
    }
    Ok(())
}
pub(crate) fn change(
    deadline: Instant,
    route: &multipathRouteSpec,
    action: routeAction,
) -> io::Result<()> {
    let family = if route.destination.address.is_ipv4() {
        addressFamily::ipv4
    } else {
        addressFamily::ipv6
    };
    let checked = super::routes::listRoutes(family, deadline, 16384)
        .and_then(|snapshot| preflight(route, &snapshot, action));
    crate::control::finishChange(deadline, checked, false, false)?;
    let (request, flags) = message(route, action)?;
    super::configure::applyMessage(deadline, request, flags)?;
    if action == routeAction::add {
        let readback = super::routes::listRoutes(family, deadline, 16384)
            .and_then(|snapshot| preflight(route, &snapshot, routeAction::delete));
        crate::control::finishChange(deadline, readback, true, true)?;
    }
    Ok(())
}
