//! Exclusive native runtime address creation, using the checked private ACK transport.
#![allow(non_snake_case, non_camel_case_types)]
use netlink_packet_core::{NLM_F_CREATE, NLM_F_EXCL};
use netlink_packet_route::{
    AddressFamily, RouteNetlinkMessage,
    address::{AddressAttribute, AddressMessage, AddressScope},
};
use std::{io, net::IpAddr, time::Instant};
fn message(index: u32, address: IpAddr, prefix: u8) -> AddressMessage {
    let mut row = AddressMessage::default();
    row.header.index = index;
    row.header.prefix_len = prefix;
    row.header.family = if address.is_ipv4() {
        AddressFamily::Inet
    } else {
        AddressFamily::Inet6
    };
    row.header.scope = if address.is_loopback() {
        AddressScope::Host
    } else if matches!(address,IpAddr::V4(value) if value.is_link_local())
        || matches!(address,IpAddr::V6(value) if value.is_unicast_link_local())
    {
        AddressScope::Link
    } else {
        AddressScope::Universe
    };
    row.attributes.push(AddressAttribute::Address(address));
    if address.is_ipv4() {
        row.attributes.push(AddressAttribute::Local(address));
    }
    row
}
pub(crate) fn addAddress(
    deadline: Instant,
    index: u32,
    address: IpAddr,
    prefix: u8,
) -> io::Result<()> {
    super::configure::applyMessage(
        deadline,
        RouteNetlinkMessage::NewAddress(message(index, address, prefix)),
        NLM_F_CREATE | NLM_F_EXCL,
    )
}
#[derive(Clone, Debug)]
struct nativeAddress {
    index: u32,
    local: IpAddr,
    peer: IpAddr,
    prefix: u8,
    flags: u32,
    simple: bool,
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn native(row: AddressMessage) -> io::Result<nativeAddress> {
    let mut local = None;
    let mut peer = None;
    let mut flags = None;
    let mut cache = None;
    let mut simple = true;
    let mut seen = std::collections::BTreeSet::new();
    use netlink_packet_core::Nla;
    for attribute in row.attributes {
        if !seen.insert(attribute.kind()) {
            return Err(invalid("Duplicate native address attribute"));
        }
        match attribute {
            AddressAttribute::Address(value) => peer = Some(value),
            AddressAttribute::Local(value) => local = Some(value),
            AddressAttribute::Flags(value) => flags = Some(value.bits()),
            AddressAttribute::CacheInfo(value) => cache = Some(value),
            AddressAttribute::Label(_) | AddressAttribute::Broadcast(_) => {}
            _ => simple = false,
        }
    }
    let peer = peer.ok_or_else(|| invalid("Native address missing"))?;
    let local = local.unwrap_or(peer);
    if local.is_ipv4() != peer.is_ipv4()
        || row.header.prefix_len > if local.is_ipv4() { 32 } else { 128 }
        || row.header.family
            != if local.is_ipv4() {
                AddressFamily::Inet
            } else {
                AddressFamily::Inet6
            }
    {
        return Err(invalid("Native address family or prefix mismatch"));
    }
    let flags = flags.unwrap_or(u32::from(row.header.flags.bits()));
    let allowed = if local.is_ipv4() { 0x81 } else { 0xc0 };
    simple &= local == peer
        && flags & 0x80 != 0
        && flags & !allowed == 0
        && cache
            .is_some_and(|value| value.ifa_valid == u32::MAX && value.ifa_preferred == u32::MAX);
    Ok(nativeAddress {
        index: row.header.index,
        local,
        peer,
        prefix: row.header.prefix_len,
        flags,
        simple,
    })
}
fn verifyDelete(rows: &[nativeAddress], index: u32, address: IpAddr, prefix: u8) -> io::Result<()> {
    let matching: Vec<_> = rows
        .iter()
        .filter(|row| row.index == index && row.local == address)
        .collect();
    if matching.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Native address not found",
        ));
    }
    if matching.len() != 1 || !matching[0].simple || matching[0].prefix != prefix {
        return Err(invalid("Ambiguous or unsupported native address policy"));
    }
    let selected = matching[0];
    if let IpAddr::V4(value) = address {
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        if selected.flags&1==0 && rows.iter().any(|row|row.index==index && row.local!=address && row.prefix==prefix && row.flags&1!=0 && matches!(row.peer,IpAddr::V4(peer) if u32::from(peer)&mask==u32::from(value)&mask)) {
            return Err(invalid("Primary address deletion could affect secondary addresses"));
        }
    }
    Ok(())
}
fn snapshot(deadline: Instant, address: IpAddr) -> io::Result<Vec<nativeAddress>> {
    use super::netlink::{decodeFrames, dumpIdentity, dumpProgress, receive};
    use netlink_packet_core::{
        NLM_F_DUMP, NLM_F_REQUEST, NetlinkHeader, NetlinkMessage, NetlinkPayload,
    };
    use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
    crate::system::timeout::remaining(deadline)?;
    let mut socket = Socket::new(NETLINK_ROUTE)?;
    let port = socket.bind_auto()?.port_number();
    socket.connect(&SocketAddr::new(0, 0))?;
    socket.set_non_blocking(true)?;
    let identity = dumpIdentity {
        sequence: 1,
        port,
        deadline,
    };
    let mut row = AddressMessage::default();
    row.header.family = if address.is_ipv4() {
        AddressFamily::Inet
    } else {
        AddressFamily::Inet6
    };
    let mut header = NetlinkHeader::default();
    header.sequence_number = 1;
    header.port_number = port;
    header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    let mut packet = NetlinkMessage::new(
        header,
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetAddress(row)),
    );
    packet.finalize();
    let mut bytes = vec![0; packet.buffer_len()];
    packet.serialize(&mut bytes);
    crate::system::timeout::remaining(deadline)?;
    if socket.send(&bytes, 0)? != bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "Incomplete address preflight query",
        ));
    }
    let mut rows = Vec::new();
    let mut total = 0usize;
    loop {
        let bytes = receive(&socket, deadline)?;
        total += bytes.len();
        if total > 16 * 1024 * 1024 {
            return Err(invalid("Native address dump exceeds byte bound"));
        }
        match decodeFrames(
            &bytes,
            &identity,
            &mut rows,
            16384,
            |message| match message {
                RouteNetlinkMessage::NewAddress(row) => native(row),
                _ => Err(invalid("Unexpected native address dump payload")),
            },
        )? {
            dumpProgress::more => {}
            dumpProgress::finished => return Ok(rows),
            dumpProgress::limited => return Err(invalid("Incomplete native address dump")),
        }
    }
}
pub(crate) fn removeAddress(
    deadline: Instant,
    index: u32,
    address: IpAddr,
    prefix: u8,
) -> io::Result<()> {
    let checked =
        snapshot(deadline, address).and_then(|rows| verifyDelete(&rows, index, address, prefix));
    crate::control::finishChange(deadline, checked, false, false)?;
    super::configure::applyMessage(
        deadline,
        RouteNetlinkMessage::DelAddress(message(index, address, prefix)),
        0,
    )
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn nativePreflightRejectsUnprovenShape() {
        use netlink_packet_route::address::CacheInfo;
        let mut row = message(19, "192.0.2.17".parse().unwrap(), 24);
        row.header.flags = netlink_packet_route::address::AddressHeaderFlags::Permanent;
        let mut cache = CacheInfo::default();
        cache.ifa_valid = u32::MAX;
        cache.ifa_preferred = u32::MAX;
        row.attributes.push(AddressAttribute::CacheInfo(cache));
        assert!(native(row.clone()).unwrap().simple);
        let mut duplicate = row.clone();
        duplicate
            .attributes
            .push(AddressAttribute::Local("192.0.2.17".parse().unwrap()));
        assert!(native(duplicate).is_err());
        let mut peer = row.clone();
        peer.attributes[0] = AddressAttribute::Address("192.0.2.18".parse().unwrap());
        assert!(!native(peer).unwrap().simple);
        let mut finite = row.clone();
        finite
            .attributes
            .retain(|value| !matches!(value, AddressAttribute::CacheInfo(_)));
        assert!(!native(finite).unwrap().simple);
        row.header.flags = netlink_packet_route::address::AddressHeaderFlags::empty();
        assert!(!native(row).unwrap().simple);
    }
    #[test]
    fn deletionRefusesCollateralAndUnknownPolicy() {
        let mut row = nativeAddress {
            index: 19,
            local: "192.0.2.17".parse().unwrap(),
            peer: "192.0.2.17".parse().unwrap(),
            prefix: 24,
            flags: 0x80,
            simple: true,
        };
        verifyDelete(&[row.clone()], 19, row.local, 24).unwrap();
        let mut secondary = row.clone();
        secondary.local = "192.0.2.18".parse().unwrap();
        secondary.peer = secondary.local;
        secondary.flags |= 1;
        assert!(verifyDelete(&[row.clone(), secondary.clone()], 19, row.local, 24).is_err());
        verifyDelete(&[row.clone(), secondary.clone()], 19, secondary.local, 24).unwrap();
        assert!(verifyDelete(&[row.clone()], 19, row.local, 25).is_err());
        assert!(verifyDelete(&[row.clone(), row.clone()], 19, row.local, 24).is_err());
        row.simple = false;
        assert!(verifyDelete(&[row.clone()], 19, row.local, 24).is_err());
    }
    #[test]
    fn nativeAddressPreservesHostAndLocalSemantics() {
        for text in [
            "192.0.2.17",
            "2001:db8::17",
            "fe80::17",
            "127.0.0.17",
            "169.254.1.17",
        ] {
            let address: IpAddr = text.parse().unwrap();
            let row = message(19, address, 24);
            assert_eq!(row.header.index, 19);
            assert_eq!(row.header.prefix_len, 24);
            assert!(row.attributes.contains(&AddressAttribute::Address(address)));
            assert_eq!(
                row.attributes.contains(&AddressAttribute::Local(address)),
                address.is_ipv4()
            );
            assert!(row.header.flags.is_empty());
            assert_eq!(row.attributes.len(), if address.is_ipv4() { 2 } else { 1 });
        }
        assert_eq!(
            message(1, "fe80::1".parse().unwrap(), 64).header.scope,
            AddressScope::Link
        );
        assert_eq!(
            message(1, "127.0.0.1".parse().unwrap(), 8).header.scope,
            AddressScope::Host
        );
    }
}
