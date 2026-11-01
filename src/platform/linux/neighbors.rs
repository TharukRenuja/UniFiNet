//! NETLINK_ROUTE IP neighbor-cache dump with the shared checked framing/transport.
#![allow(non_snake_case)]
use super::netlink::{decodeFrames, dumpIdentity, dumpProgress, receive};
use crate::system::{
    addressFamily,
    neighbors::{neighborRecord, neighborSnapshot, neighborState},
    timeout::remaining,
};
use netlink_packet_core::{
    NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST, NetlinkHeader, NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::{
    AddressFamily, RouteNetlinkMessage,
    neighbour::{NeighbourAddress, NeighbourAttribute, NeighbourMessage},
};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use std::{
    io,
    net::IpAddr,
    sync::atomic::{AtomicU32, Ordering},
    time::Instant,
};
#[allow(non_upper_case_globals)]
static nextSequence: AtomicU32 = AtomicU32::new(1);
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn translate(message: NeighbourMessage, family: addressFamily) -> io::Result<neighborRecord> {
    let expected = if family == addressFamily::ipv4 {
        AddressFamily::Inet
    } else {
        AddressFamily::Inet6
    };
    if message.header.family != expected || message.header.ifindex == 0 {
        return Err(invalid("Invalid neighbor family/interface"));
    }
    let nativeState = u16::from(message.header.state);
    let state = match nativeState {
        0 => neighborState::none,
        1 => neighborState::incomplete,
        2 => neighborState::reachable,
        4 => neighborState::stale,
        8 => neighborState::delay,
        16 => neighborState::probe,
        32 => neighborState::failed,
        64 => neighborState::noArp,
        128 => neighborState::permanent,
        _ => neighborState::unknown,
    };
    let flags = message.header.flags.bits();
    let mut address = None;
    let mut linkAddress = None;
    let mut cacheAges = None;
    let mut seenLink = false;
    for attribute in message.attributes {
        match attribute {
            NeighbourAttribute::Destination(value) => {
                if address.is_some() {
                    return Err(invalid("Duplicate neighbor destination"));
                }
                address = Some(match value {
                    NeighbourAddress::Inet(value) if family == addressFamily::ipv4 => {
                        IpAddr::V4(value)
                    }
                    NeighbourAddress::Inet6(value) if family == addressFamily::ipv6 => {
                        IpAddr::V6(value)
                    }
                    _ => return Err(invalid("Neighbor destination family mismatch")),
                });
            }
            NeighbourAttribute::LinkLayerAddress(value) => {
                if seenLink || value.len() > 256 {
                    return Err(invalid("Invalid neighbor link address"));
                }
                seenLink = true;
                linkAddress = (!value.is_empty()).then_some(value);
            }
            NeighbourAttribute::CacheInfo(value) => {
                if cacheAges.is_some() {
                    return Err(invalid("Duplicate neighbor cache ages"));
                }
                cacheAges = Some(crate::system::neighbors::neighborCacheAges {
                    confirmedTicks: value.confirmed,
                    usedTicks: value.used,
                    updatedTicks: value.updated,
                });
            }
            _ => {}
        }
    }
    Ok(neighborRecord {
        nativeRouteInterfaceIndex: None,
        interfaceIndex: message.header.ifindex,
        address: address.ok_or_else(|| invalid("Neighbor destination missing"))?,
        scopeId: None,
        linkAddress,
        state,
        nativeState: Some(u32::from(nativeState)),
        nativeFlags: u32::from(flags),
        isRouter: Some(flags & 128 != 0),
        cacheAges,
    })
}
pub(crate) fn listNeighbors(
    family: addressFamily,
    deadline: Instant,
    limit: usize,
) -> io::Result<neighborSnapshot> {
    remaining(deadline)?;
    let mut socket = Socket::new(NETLINK_ROUTE)?;
    let port = socket.bind_auto()?.port_number();
    socket.connect(&SocketAddr::new(0, 0))?;
    socket.set_non_blocking(true)?;
    let identity = dumpIdentity {
        sequence: nextSequence.fetch_add(1, Ordering::Relaxed),
        port,
        deadline,
    };
    let mut request = NeighbourMessage::default();
    request.header.family = if family == addressFamily::ipv4 {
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
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetNeighbour(request)),
    );
    packet.finalize();
    let mut bytes = vec![0; packet.buffer_len()];
    packet.serialize(&mut bytes);
    remaining(deadline)?;
    if socket.send(&bytes, 0)? != bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "Incomplete native neighbor query",
        ));
    }
    let mut snapshot = neighborSnapshot {
        provider: "linuxRtnetlinkNeighbors",
        family,
        records: Vec::new(),
        truncated: false,
    };
    let mut receivedBytes = 0;
    loop {
        let bytes = receive(&socket, deadline)?;
        receivedBytes += bytes.len();
        if receivedBytes > 16 * 1024 * 1024 {
            return Err(invalid("Neighbor dump exceeds aggregate byte limit"));
        }
        let progress =
            decodeFrames(
                &bytes,
                &identity,
                &mut snapshot.records,
                limit,
                |message| match message {
                    RouteNetlinkMessage::NewNeighbour(message) => translate(message, family),
                    _ => Err(invalid("Unexpected neighbor dump payload")),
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
#[cfg(test)]
mod checks {
    use super::*;
    fn row() -> NeighbourMessage {
        let mut message = NeighbourMessage::default();
        message.header.family = AddressFamily::Inet;
        message.header.ifindex = 7;
        message.header.state = 2u16.into();
        message.header.flags =
            netlink_packet_route::neighbour::NeighbourFlags::from_bits_retain(128);
        message.attributes.push(NeighbourAttribute::Destination(
            "192.0.2.1".parse::<std::net::Ipv4Addr>().unwrap().into(),
        ));
        message
    }
    #[test]
    fn nativeDumpFramingPreservesFailuresAndBounds() {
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
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(row())),
            NLM_F_MULTIPART,
        );
        let done = frame(NetlinkPayload::Done(DoneMessage::default()), 0);
        let mut records = Vec::new();
        assert_eq!(
            decodeFrames(
                &[data.clone(), done.clone()].concat(),
                &identity,
                &mut records,
                1,
                |value| match value {
                    RouteNetlinkMessage::NewNeighbour(value) =>
                        translate(value, addressFamily::ipv4),
                    _ => Err(invalid("Wrong row")),
                }
            )
            .unwrap(),
            dumpProgress::finished
        );
        assert_eq!(records[0].address, "192.0.2.1".parse::<IpAddr>().unwrap());
        assert_eq!(
            decodeFrames(
                &[data.clone(), data, done].concat(),
                &identity,
                &mut Vec::new(),
                1,
                |value| match value {
                    RouteNetlinkMessage::NewNeighbour(value) =>
                        translate(value, addressFamily::ipv4),
                    _ => Err(invalid("Wrong row")),
                }
            )
            .unwrap(),
            dumpProgress::limited
        );
        let mut error = ErrorMessage::default();
        error.code = std::num::NonZeroI32::new(-libc::EPERM);
        let error = frame(NetlinkPayload::Error(error), 0);
        let result: io::Result<dumpProgress> = decodeFrames(
            &error,
            &identity,
            &mut Vec::<neighborRecord>::new(),
            1,
            |_: RouteNetlinkMessage| unreachable!(),
        );
        assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::EPERM));
    }
    #[test]
    fn statesUnknownAddressesAndMetadata() {
        let mut message = row();
        let record = translate(message.clone(), addressFamily::ipv4).unwrap();
        assert_eq!(record.state, neighborState::reachable);
        assert_eq!(record.isRouter, Some(true));
        assert_eq!(record.linkAddress, None);
        message.header.state = 0x1234u16.into();
        message
            .attributes
            .push(NeighbourAttribute::LinkLayerAddress(vec![1; 8]));
        let record = translate(message.clone(), addressFamily::ipv4).unwrap();
        assert_eq!(record.nativeState, Some(0x1234));
        assert_eq!(record.state, neighborState::unknown);
        assert_eq!(record.linkAddress.unwrap().len(), 8);
        assert!(translate(message.clone(), addressFamily::ipv6).is_err());
        message.attributes.push(message.attributes[0].clone());
        assert!(translate(message, addressFamily::ipv4).is_err());
        let mut missing = row();
        missing.attributes.clear();
        assert!(translate(missing, addressFamily::ipv4).is_err());
        let mut duplicate = row();
        duplicate.attributes.extend([
            NeighbourAttribute::LinkLayerAddress(vec![]),
            NeighbourAttribute::LinkLayerAddress(vec![]),
        ]);
        assert!(translate(duplicate, addressFamily::ipv4).is_err());
        let mut oversize = row();
        oversize
            .attributes
            .push(NeighbourAttribute::LinkLayerAddress(vec![0; 257]));
        assert!(translate(oversize, addressFamily::ipv4).is_err());
    }
    #[test]
    fn cacheAgesPreserveZeroAndRejectDuplicates() {
        let info = netlink_packet_route::neighbour::NeighbourCacheInfo::parse(&[0; 16]).unwrap();
        let mut message = row();
        assert!(
            translate(message.clone(), addressFamily::ipv4)
                .unwrap()
                .cacheAges
                .is_none()
        );
        message
            .attributes
            .push(NeighbourAttribute::CacheInfo(info.clone()));
        let ages = translate(message.clone(), addressFamily::ipv4)
            .unwrap()
            .cacheAges
            .unwrap();
        assert_eq!(
            (ages.confirmedTicks, ages.usedTicks, ages.updatedTicks),
            (0, 0, 0)
        );
        message.attributes.push(NeighbourAttribute::CacheInfo(info));
        assert!(translate(message, addressFamily::ipv4).is_err());
    }
}
