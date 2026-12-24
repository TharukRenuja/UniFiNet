//! Native rtnetlink route records, including table/selector and weighted multipath evidence.
#![allow(non_snake_case)]
use super::netlink::{decodeFrames, dumpIdentity, dumpProgress, receive};
use crate::system::{
    addressFamily,
    routes::{checkPrefix, routeGateway, routeNextHop, routeRecord, routeSnapshot},
    timeout::remaining,
};
use netlink_packet_core::{
    NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST, NetlinkHeader, NetlinkMessage, NetlinkPayload, Nla,
};
use netlink_packet_route::{
    AddressFamily, RouteNetlinkMessage,
    route::{RouteAddress, RouteAttribute, RouteMessage, RouteNextHop, RouteVia},
};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::atomic::{AtomicU32, Ordering},
    time::Instant,
};
#[allow(non_upper_case_globals)]
static nextSequence: AtomicU32 = AtomicU32::new(1);
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn assign<T>(field: &mut Option<T>, value: T) -> io::Result<()> {
    if field.is_some() {
        return Err(invalid("Duplicate native route attribute"));
    }
    *field = Some(value);
    Ok(())
}
fn address(value: RouteAddress, family: addressFamily) -> io::Result<IpAddr> {
    match value {
        RouteAddress::Inet(value) if family == addressFamily::ipv4 => Ok(value.into()),
        RouteAddress::Inet6(value) if family == addressFamily::ipv6 => Ok(value.into()),
        _ => Err(invalid("Route address family mismatch")),
    }
}
fn via(value: RouteVia) -> io::Result<IpAddr> {
    match value {
        RouteVia::Inet(value) => Ok(value.into()),
        RouteVia::Inet6(value) => Ok(value.into()),
        _ => Err(invalid("Non-IP route gateway is unsupported")),
    }
}
fn path(native: RouteNextHop, family: addressFamily, weighted: bool) -> io::Result<routeNextHop> {
    let mut gateway = None;
    let mut unhandledAttributes = Vec::new();
    for attribute in native.attributes {
        match attribute {
            RouteAttribute::Gateway(value) => assign(&mut gateway, address(value, family)?)?,
            RouteAttribute::Via(value) => assign(&mut gateway, via(value)?)?,
            value => unhandledAttributes.push(value.kind()),
        }
    }
    Ok(routeNextHop {
        interfaceIndex: (native.interface_index != 0).then_some(native.interface_index),
        gateway: gateway.map(|address| routeGateway {
            address,
            scopeId: None,
        }),
        weight: weighted.then_some(u16::from(native.hops) + 1),
        nativeHops: Some(native.hops),
        nativeFlags: Some(u32::from(native.flags.bits())),
        unhandledAttributes,
    })
}
fn translate(message: RouteMessage, family: addressFamily) -> io::Result<routeRecord> {
    let header = message.header;
    if header.address_family
        != if family == addressFamily::ipv4 {
            AddressFamily::Inet
        } else {
            AddressFamily::Inet6
        }
    {
        return Err(invalid("Native route family mismatch"));
    }
    let mut destination = None;
    let mut source = None;
    let mut preferredSource = None;
    let mut table = None;
    let mut metric = None;
    let mut gateway = None;
    let mut interface = None;
    let mut multipath = None;
    let mut nextHopId = None;
    let mut unhandledAttributes = Vec::new();
    for attribute in message.attributes {
        match attribute {
            RouteAttribute::Destination(value) => {
                assign(&mut destination, address(value, family)?)?
            }
            RouteAttribute::Source(value) => assign(&mut source, address(value, family)?)?,
            RouteAttribute::PrefSource(value) => {
                assign(&mut preferredSource, address(value, family)?)?
            }
            RouteAttribute::Table(value) => assign(&mut table, value)?,
            RouteAttribute::Priority(value) => assign(&mut metric, value)?,
            RouteAttribute::Oif(value) => {
                if value == 0 {
                    return Err(invalid("Zero route output interface"));
                }
                assign(&mut interface, value)?;
            }
            RouteAttribute::Gateway(value) => assign(&mut gateway, address(value, family)?)?,
            RouteAttribute::Via(value) => assign(&mut gateway, via(value)?)?,
            RouteAttribute::NhId(value) => assign(&mut nextHopId, value)?,
            RouteAttribute::MultiPath(values) => {
                if values.is_empty() || values.len() > 4096 {
                    return Err(invalid("Invalid native multipath size"));
                }
                assign(
                    &mut multipath,
                    values
                        .into_iter()
                        .map(|value| path(value, family, u8::from(header.kind) == 1))
                        .collect::<io::Result<Vec<_>>>()?,
                )?;
            }
            value => unhandledAttributes.push(value.kind()),
        }
    }
    let unspecified = if family == addressFamily::ipv4 {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    let destination = checkPrefix(
        match destination {
            Some(value) => value,
            None if header.destination_prefix_length == 0 => unspecified,
            None => return Err(invalid("Route destination missing for nonzero prefix")),
        },
        header.destination_prefix_length,
    )?;
    let source = match source {
        Some(value) => Some(checkPrefix(value, header.source_prefix_length)?),
        None if header.source_prefix_length == 0 => None,
        None => return Err(invalid("Route source missing for nonzero source prefix")),
    };
    let directNextHop = if interface.is_some() || gateway.is_some() {
        Some(routeNextHop {
            interfaceIndex: interface,
            gateway: gateway.map(|address| routeGateway {
                address,
                scopeId: None,
            }),
            weight: None,
            nativeHops: None,
            nativeFlags: None,
            unhandledAttributes: Vec::new(),
        })
    } else {
        None
    };
    let nextHops = multipath.unwrap_or_default();
    Ok(routeRecord {
        destination,
        source,
        preferredSource,
        tableId: Some(table.unwrap_or(u32::from(header.table))),
        metric,
        nativeKind: Some(u32::from(u8::from(header.kind))),
        nativeProtocol: Some(u32::from(u8::from(header.protocol))),
        nativeScope: Some(u32::from(u8::from(header.scope))),
        nativeFlags: Some(header.flags.bits()),
        typeOfService: Some(header.tos),
        nextHopId,
        directNextHop,
        nextHops,
        unhandledAttributes,
    })
}
/// Without an IPv6 stack, rtnetlink answers an IPv6 dump with other families.
fn requireIpv6() -> io::Result<()> {
    let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd >= 0 {
        unsafe { libc::close(fd) };
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::EAFNOSUPPORT) {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "IPv6 is not available"));
    }
    Err(error)
}
pub(crate) fn listRoutes(
    family: addressFamily,
    deadline: Instant,
    limit: usize,
) -> io::Result<routeSnapshot> {
    remaining(deadline)?;
    if family == addressFamily::ipv6 {
        requireIpv6()?;
    }
    let mut socket = Socket::new(NETLINK_ROUTE)?;
    let port = socket.bind_auto()?.port_number();
    socket.connect(&SocketAddr::new(0, 0))?;
    socket.set_non_blocking(true)?;
    let identity = dumpIdentity {
        sequence: nextSequence.fetch_add(1, Ordering::Relaxed),
        port,
        deadline,
    };
    let mut request = RouteMessage::default();
    request.header.address_family = if family == addressFamily::ipv4 {
        AddressFamily::Inet
    } else {
        AddressFamily::Inet6
    };
    let mut header = NetlinkHeader::default();
    header.flags = NLM_F_REQUEST | NLM_F_DUMP | NLM_F_ACK;
    header.sequence_number = identity.sequence;
    header.port_number = port;
    let mut packet = NetlinkMessage::new(
        header,
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetRoute(request)),
    );
    packet.finalize();
    let mut bytes = vec![0; packet.buffer_len()];
    packet.serialize(&mut bytes);
    remaining(deadline)?;
    if socket.send(&bytes, 0)? != bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "Incomplete native route query",
        ));
    }
    let mut snapshot = routeSnapshot {
        provider: "linuxRtnetlinkRoutes",
        family,
        records: Vec::new(),
        truncated: false,
    };
    let mut receivedBytes = 0;
    loop {
        let bytes = receive(&socket, deadline)?;
        receivedBytes += bytes.len();
        if receivedBytes > 16 * 1024 * 1024 {
            return Err(invalid("Route dump exceeds aggregate byte limit"));
        }
        let progress =
            decodeFrames(
                &bytes,
                &identity,
                &mut snapshot.records,
                limit,
                |message| match message {
                    RouteNetlinkMessage::NewRoute(value) => translate(value, family),
                    _ => Err(invalid("Unexpected native route payload")),
                },
            )?;
        remaining(deadline)?;
        match progress {
            dumpProgress::more => {}
            dumpProgress::finished => return Ok(snapshot),
            dumpProgress::limited => {
                snapshot.truncated = true;
                return Ok(snapshot);
            }
        }
    }
}
fn lookupReply(
    bytes: &[u8],
    identity: &dumpIdentity,
    family: addressFamily,
) -> io::Result<routeRecord> {
    use netlink_packet_core::{NLM_F_DUMP_INTR, NLM_F_MULTIPART, NetlinkBuffer};
    let buffer = NetlinkBuffer::new_checked(bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let length = buffer.length() as usize;
    if bytes.len() != length && bytes.len() != ((length + 3) & !3) {
        return Err(invalid("Route lookup reply has extra or truncated frames"));
    }
    let packet = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&bytes[..length])
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if packet.header.sequence_number != identity.sequence
        || ![0, identity.port].contains(&packet.header.port_number)
        || packet.header.flags & (NLM_F_MULTIPART | NLM_F_DUMP_INTR) != 0
    {
        return Err(invalid(
            "Route lookup reply identity or single-reply framing mismatch",
        ));
    }
    match packet.payload {
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(value)) => {
            translate(value, family)
        }
        NetlinkPayload::Error(error) => {
            let code = error
                .raw_code()
                .checked_neg()
                .filter(|code| *code > 0)
                .ok_or_else(|| invalid("Invalid route lookup error code"))?;
            Err(io::Error::from_raw_os_error(code))
        }
        _ => Err(invalid("Unexpected route lookup reply")),
    }
}

pub(crate) fn lookupRoute(
    destination: IpAddr,
    selectors: crate::system::routes::routeLookupSelectors,
    deadline: Instant,
) -> io::Result<crate::system::routes::routeLookup> {
    remaining(deadline)?;
    let crate::system::routes::routeLookupSelectors {
        interfaceIndex,
        packetMark,
        sourceAddress,
        flow,
        ingressInterfaceIndex,
    } = selectors;
    let mut socket = Socket::new(NETLINK_ROUTE)?;
    let port = socket.bind_auto()?.port_number();
    socket.connect(&SocketAddr::new(0, 0))?;
    socket.set_non_blocking(true)?;
    let identity = dumpIdentity {
        sequence: nextSequence.fetch_add(1, Ordering::Relaxed),
        port,
        deadline,
    };
    let mut request = RouteMessage::default();
    let family = match destination {
        IpAddr::V4(value) => {
            request.header.address_family = AddressFamily::Inet;
            request.header.destination_prefix_length = 32;
            request
                .attributes
                .push(RouteAttribute::Destination(value.into()));
            addressFamily::ipv4
        }
        IpAddr::V6(value) => {
            request.header.address_family = AddressFamily::Inet6;
            request.header.destination_prefix_length = 128;
            request
                .attributes
                .push(RouteAttribute::Destination(value.into()));
            addressFamily::ipv6
        }
    };
    if let Some(index) = interfaceIndex {
        request.attributes.push(RouteAttribute::Oif(index));
    }
    if let Some(source) = sourceAddress {
        request.header.source_prefix_length = if source.is_ipv4() { 32 } else { 128 };
        request
            .attributes
            .push(RouteAttribute::Source(match source {
                IpAddr::V4(value) => value.into(),
                IpAddr::V6(value) => value.into(),
            }));
    }
    if let Some(mark) = packetMark {
        request.attributes.push(RouteAttribute::Mark(mark));
    }
    if let Some(flow) = flow {
        request
            .attributes
            .push(RouteAttribute::IpProto(flow.ipProtocol));
        if let Some(port) = flow.sourcePort {
            request.attributes.push(RouteAttribute::Sport(port));
        }
        if let Some(port) = flow.destinationPort {
            request.attributes.push(RouteAttribute::Dport(port));
        }
    }
    if let Some(index) = ingressInterfaceIndex {
        request.attributes.push(RouteAttribute::Iif(index));
    } else {
        request
            .attributes
            .push(RouteAttribute::Uid(unsafe { libc::geteuid() }));
    }
    let mut header = NetlinkHeader::default();
    header.flags = NLM_F_REQUEST;
    header.sequence_number = identity.sequence;
    header.port_number = port;
    let mut packet = NetlinkMessage::new(
        header,
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetRoute(request)),
    );
    packet.finalize();
    let mut bytes = vec![0; packet.buffer_len()];
    packet.serialize(&mut bytes);
    remaining(deadline)?;
    if socket.send(&bytes, 0)? != bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "Incomplete native route lookup request",
        ));
    }
    let bytes = receive(&socket, deadline)?;
    let route = lookupReply(&bytes, &identity, family)?;
    remaining(deadline)?;
    Ok(crate::system::routes::routeLookup {
        provider: "linuxRtnetlinkRouteLookup",
        destination,
        selectedSource: route.preferredSource.map(|address| routeGateway {
            address,
            scopeId: None,
        }),
        route,
    })
}

#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn lookupFramesRejectWrongIdentityAndPreserveNativeErrors() {
        use netlink_packet_core::{ErrorMessage, NLM_F_MULTIPART};
        let identity = dumpIdentity {
            sequence: 7,
            port: 11,
            deadline: Instant::now() + std::time::Duration::from_secs(2),
        };
        let mut header = NetlinkHeader::default();
        header.sequence_number = 7;
        header.port_number = 11;
        fn serialize(
            header: NetlinkHeader,
            payload: NetlinkPayload<RouteNetlinkMessage>,
        ) -> Vec<u8> {
            let mut packet = NetlinkMessage::new(header, payload);
            packet.finalize();
            let mut bytes = vec![0; packet.buffer_len()];
            packet.serialize(&mut bytes);
            bytes
        }
        let data = serialize(
            header,
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(row())),
        );
        assert!(lookupReply(&data, &identity, addressFamily::ipv4).is_ok());
        assert!(lookupReply(&data, &identity, addressFamily::ipv6).is_err());
        assert!(
            lookupReply(
                &[data.clone(), data.clone()].concat(),
                &identity,
                addressFamily::ipv4
            )
            .is_err()
        );
        for length in 0..data.len() {
            assert!(lookupReply(&data[..length], &identity, addressFamily::ipv4).is_err());
        }
        header.sequence_number = 8;
        assert!(
            lookupReply(
                &serialize(
                    header,
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(row()))
                ),
                &identity,
                addressFamily::ipv4
            )
            .is_err()
        );
        header.sequence_number = 7;
        header.flags = NLM_F_MULTIPART;
        assert!(
            lookupReply(
                &serialize(
                    header,
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(row()))
                ),
                &identity,
                addressFamily::ipv4
            )
            .is_err()
        );
        header.flags = 0;
        let mut error = ErrorMessage::default();
        error.code = std::num::NonZeroI32::new(-libc::ENETUNREACH);
        assert_eq!(
            lookupReply(
                &serialize(header, NetlinkPayload::Error(error)),
                &identity,
                addressFamily::ipv4
            )
            .unwrap_err()
            .raw_os_error(),
            Some(libc::ENETUNREACH)
        );
        assert!(
            lookupReply(
                &serialize(header, NetlinkPayload::Error(ErrorMessage::default())),
                &identity,
                addressFamily::ipv4
            )
            .is_err()
        );
    }

    fn row() -> RouteMessage {
        let mut value = RouteMessage::default();
        value.header.address_family = AddressFamily::Inet;
        value.header.table = 254;
        value.header.kind = netlink_packet_route::route::RouteType::Unicast;
        value
    }
    #[test]
    fn routeWireDumpPreservesErrorsAndLimits() {
        use netlink_packet_core::{DoneMessage, ErrorMessage, NLM_F_MULTIPART};
        fn frame(payload: NetlinkPayload<RouteNetlinkMessage>, flags: u16) -> Vec<u8> {
            let mut header = NetlinkHeader::default();
            header.flags = flags;
            header.sequence_number = 7;
            header.port_number = 11;
            let mut packet = NetlinkMessage::new(header, payload);
            packet.finalize();
            let mut bytes = vec![0; packet.buffer_len()];
            packet.serialize(&mut bytes);
            bytes
        }
        let identity = dumpIdentity {
            sequence: 7,
            port: 11,
            deadline: Instant::now() + std::time::Duration::from_secs(3),
        };
        let data = frame(
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(row())),
            NLM_F_MULTIPART,
        );
        let done = frame(NetlinkPayload::Done(DoneMessage::default()), 0);
        let mut records = Vec::new();
        let decode = |value| match value {
            RouteNetlinkMessage::NewRoute(value) => translate(value, addressFamily::ipv4),
            _ => Err(invalid("Wrong route row")),
        };
        assert_eq!(
            decodeFrames(
                &[data.clone(), done.clone()].concat(),
                &identity,
                &mut records,
                1,
                decode
            )
            .unwrap(),
            dumpProgress::finished
        );
        assert_eq!(records[0].tableId, Some(254));
        assert_eq!(
            decodeFrames(
                &[data.clone(), data, done].concat(),
                &identity,
                &mut Vec::new(),
                1,
                decode
            )
            .unwrap(),
            dumpProgress::limited
        );
        let mut error = ErrorMessage::default();
        error.code = std::num::NonZeroI32::new(-libc::EPERM);
        assert_eq!(
            decodeFrames(
                &frame(NetlinkPayload::Error(error), 0),
                &identity,
                &mut Vec::<routeRecord>::new(),
                1,
                decode
            )
            .unwrap_err()
            .raw_os_error(),
            Some(libc::EPERM)
        );
    }
    #[test]
    fn tablesSelectorsAndMalformedFields() {
        let mut value = row();
        value.header.destination_prefix_length = 24;
        value.header.source_prefix_length = 8;
        value.header.tos = 16;
        value.attributes = vec![
            RouteAttribute::Destination("192.0.2.0".parse::<Ipv4Addr>().unwrap().into()),
            RouteAttribute::Source("10.0.0.0".parse::<Ipv4Addr>().unwrap().into()),
            RouteAttribute::Table(1001),
            RouteAttribute::Priority(42),
            RouteAttribute::Mark(7),
        ];
        let record = translate(value.clone(), addressFamily::ipv4).unwrap();
        assert_eq!(record.tableId, Some(1001));
        assert_eq!(record.metric, Some(42));
        assert_eq!(record.typeOfService, Some(16));
        assert_eq!(record.source.unwrap().prefixLength, 8);
        assert!(!record.unhandledAttributes.is_empty());
        value.attributes.push(RouteAttribute::Table(1002));
        assert!(translate(value, addressFamily::ipv4).is_err());
        let mut invalid = row();
        invalid.header.destination_prefix_length = 24;
        assert!(translate(invalid, addressFamily::ipv4).is_err());
        let mut invalid = row();
        invalid.header.destination_prefix_length = 33;
        assert!(translate(invalid, addressFamily::ipv4).is_err());
    }
    #[test]
    fn weightedPathsAndCrossFamilyGateways() {
        let mut value = row();
        let mut first = RouteNextHop::default();
        first.interface_index = 7;
        first.hops = 0;
        first.attributes.push(RouteAttribute::Gateway(
            "192.0.2.1".parse::<Ipv4Addr>().unwrap().into(),
        ));
        let mut second = first.clone();
        second.interface_index = 8;
        second.hops = 255;
        value
            .attributes
            .push(RouteAttribute::MultiPath(vec![first, second]));
        let record = translate(value.clone(), addressFamily::ipv4).unwrap();
        assert_eq!(record.nextHops[0].weight, Some(1));
        assert_eq!(record.nextHops[1].weight, Some(256));
        let mut multicast = value.clone();
        multicast.header.kind = netlink_packet_route::route::RouteType::Multicast;
        let multicast = translate(multicast, addressFamily::ipv4).unwrap();
        assert_eq!(multicast.nextHops[1].weight, None);
        assert_eq!(multicast.nextHops[1].nativeHops, Some(255));
        value.attributes.push(RouteAttribute::Oif(7));
        assert_eq!(
            translate(value, addressFamily::ipv4)
                .unwrap()
                .directNextHop
                .unwrap()
                .interfaceIndex,
            Some(7)
        );
        let mut value = row();
        value.attributes = vec![
            RouteAttribute::Oif(7),
            RouteAttribute::Via("fe80::1".parse::<Ipv6Addr>().unwrap().into()),
        ];
        assert!(
            translate(value, addressFamily::ipv4)
                .unwrap()
                .directNextHop
                .as_ref()
                .unwrap()
                .gateway
                .as_ref()
                .unwrap()
                .address
                .is_ipv6()
        );
        assert!(
            translate(row(), addressFamily::ipv4)
                .unwrap()
                .destination
                .address
                .is_unspecified()
        );
    }
}
