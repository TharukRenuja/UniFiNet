//! Bounded read-only Linux routing-policy inspection using the shared netlink transport.
#![allow(non_snake_case, non_camel_case_types)]
use super::netlink::{decodeFrames, dumpIdentity, dumpProgress, receive};
use crate::system::{
    addressFamily,
    policy::{routingRule, ruleSnapshot},
    routes::checkPrefix,
    timeout::remaining,
};
use netlink_packet_core::{
    NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST, NetlinkDeserializable, NetlinkHeader, NetlinkMessage,
    NetlinkPayload, NlasIterator, Parseable,
};
use netlink_packet_route::{
    AddressFamily, RouteNetlinkMessage,
    rule::{RuleAttribute, RuleHeader, RuleMessage},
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
fn assign<valueType>(field: &mut Option<valueType>, value: valueType) -> io::Result<()> {
    if field.is_some() {
        return Err(invalid("Duplicate routing-rule attribute"));
    }
    *field = Some(value);
    Ok(())
}
fn interfaceName(value: String) -> io::Result<String> {
    if value.is_empty() || value.len() >= 16 || value.as_bytes().contains(&0) {
        return Err(invalid("Invalid native rule interface name"));
    }
    Ok(value)
}
fn prefix(
    value: Option<IpAddr>,
    length: u8,
    family: addressFamily,
) -> io::Result<crate::system::routes::routePrefix> {
    let unspecified = if family == addressFamily::ipv4 {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    if value.is_none() && length != 0 {
        return Err(invalid("Missing nonzero routing-rule prefix"));
    }
    let address = value.unwrap_or(unspecified);
    if address.is_ipv4() != (family == addressFamily::ipv4) {
        return Err(invalid("Rule prefix family mismatch"));
    }
    checkPrefix(address, length)
}
struct nativeRule {
    family: addressFamily,
    record: routingRule,
}
impl NetlinkDeserializable for nativeRule {
    type Error = io::Error;
    fn deserialize(header: &NetlinkHeader, payload: &[u8]) -> io::Result<Self> {
        if header.message_type != 32 {
            return Err(invalid("Unexpected native rule message type"));
        }
        let header = RuleHeader::parse(payload)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if payload[5] != 0 || payload[6] != 0 {
            return Err(invalid("Nonzero reserved rule header"));
        }
        let family = match header.family {
            AddressFamily::Inet => addressFamily::ipv4,
            AddressFamily::Inet6 => addressFamily::ipv6,
            _ => return Err(invalid("Unsupported native rule family")),
        };
        let mut record = routingRule {
            source: prefix(None, 0, family)?,
            destination: prefix(None, 0, family)?,
            priority: None,
            tableId: u32::from(header.table),
            nativeAction: header.action.into(),
            nativeFlags: header.flags.bits(),
            typeOfService: header.tos,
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
            suppressPrefixLength: None,
            suppressInterfaceGroup: None,
            layer3MasterDevice: None,
            originProtocol: None,
            unhandledAttributes: Vec::new(),
        };
        let mut source = None;
        let mut destination = None;
        let mut table = None;
        for (index, attribute) in NlasIterator::new(&payload[12..]).enumerate() {
            if index >= 128 {
                return Err(invalid("Rule attribute count exceeds limit"));
            }
            let attribute =
                attribute.map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            let kind = attribute.kind();
            if kind <= 24
                && (attribute.nested_flag() || (attribute.network_byte_order_flag() && kind != 12))
            {
                return Err(invalid("Unexpected rule attribute encoding flags"));
            }
            if kind == 18 {
                if !attribute.value().is_empty() {
                    return Err(invalid("Nonempty rule padding"));
                }
                continue;
            }
            if kind == 12 {
                // Pinned RuleAttribute::TunId is u32; the kernel ABI is big-endian u64.
                let bytes = attribute
                    .value()
                    .try_into()
                    .map_err(|_| invalid("Invalid 64-bit rule tunnel ID"))?;
                assign(&mut record.tunnelId, u64::from_be_bytes(bytes))?;
                continue;
            }
            if kind == 19 && attribute.value() != [0] && attribute.value() != [1] {
                return Err(invalid("Invalid rule layer-3 master flag"));
            }
            let decoded = RuleAttribute::parse(&attribute)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            match decoded {
                RuleAttribute::Source(value) => assign(&mut source, value)?,
                RuleAttribute::Destination(value) => assign(&mut destination, value)?,
                RuleAttribute::Table(value) => assign(&mut table, value)?,
                RuleAttribute::Priority(value) => assign(&mut record.priority, value)?,
                RuleAttribute::Iifname(value) => {
                    assign(&mut record.inputInterfaceName, interfaceName(value)?)?
                }
                RuleAttribute::Oifname(value) => {
                    assign(&mut record.outputInterfaceName, interfaceName(value)?)?
                }
                RuleAttribute::FwMark(value) => assign(&mut record.mark, value)?,
                RuleAttribute::FwMask(value) => assign(&mut record.markMask, value)?,
                RuleAttribute::Goto(value) => assign(&mut record.gotoPriority, value)?,
                RuleAttribute::SuppressPrefixLen(value) => {
                    assign(&mut record.suppressPrefixLength, value)?
                }
                RuleAttribute::SuppressIfGroup(value) => {
                    assign(&mut record.suppressInterfaceGroup, value)?
                }
                RuleAttribute::L3MDev(value) => assign(&mut record.layer3MasterDevice, value)?,
                RuleAttribute::Protocol(value) => assign(&mut record.originProtocol, value.into())?,
                RuleAttribute::IpProtocol(value) => assign(&mut record.ipProtocol, value.into())?,
                RuleAttribute::UidRange(value) => {
                    if value.start > value.end {
                        return Err(invalid("Reversed native user-ID range"));
                    }
                    assign(&mut record.userIdRange, value.start..=value.end)?;
                }
                RuleAttribute::SourcePortRange(value) => {
                    if value.start > value.end {
                        return Err(invalid("Reversed native source-port range"));
                    }
                    assign(&mut record.sourcePortRange, value.start..=value.end)?;
                }
                RuleAttribute::DestinationPortRange(value) => {
                    if value.start > value.end {
                        return Err(invalid("Reversed native destination-port range"));
                    }
                    assign(&mut record.destinationPortRange, value.start..=value.end)?;
                }
                _ => record.unhandledAttributes.push(kind),
            }
        }
        record.source = prefix(source, header.src_len, family)?;
        record.destination = prefix(destination, header.dst_len, family)?;
        record.tableId = table.unwrap_or(record.tableId);
        Ok(Self { family, record })
    }
}
pub(crate) fn listRoutingRules(
    family: addressFamily,
    deadline: Instant,
    limit: usize,
) -> io::Result<ruleSnapshot> {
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
    let mut request = RuleMessage::default();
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
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetRule(request)),
    );
    packet.finalize();
    let mut bytes = vec![0; packet.buffer_len()];
    packet.serialize(&mut bytes);
    remaining(deadline)?;
    if socket.send(&bytes, 0)? != bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "Incomplete native rule query",
        ));
    }
    let mut snapshot = ruleSnapshot {
        provider: "linuxRtnetlinkRules",
        family,
        records: Vec::new(),
        truncated: false,
    };
    let mut receivedBytes = 0;
    loop {
        let bytes = receive(&socket, deadline)?;
        receivedBytes += bytes.len();
        if receivedBytes > 16 * 1024 * 1024 {
            return Err(invalid("Rule dump exceeds aggregate byte limit"));
        }
        let progress = decodeFrames(
            &bytes,
            &identity,
            &mut snapshot.records,
            limit,
            |value: nativeRule| {
                if value.family != family {
                    return Err(invalid("Native rule family differs from query"));
                }
                Ok(value.record)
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
mod tests {
    use super::*;
    fn header() -> NetlinkHeader {
        let mut header = NetlinkHeader::default();
        header.message_type = 32;
        header
    }
    fn base() -> Vec<u8> {
        let mut bytes = vec![0; 12];
        bytes[0] = 2;
        bytes[4] = 254;
        bytes[7] = 1;
        bytes
    }
    fn attribute(bytes: &mut Vec<u8>, kind: u16, value: &[u8]) {
        let length = value.len() + 4;
        bytes.extend_from_slice(&(length as u16).to_ne_bytes());
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(value);
        while !bytes.len().is_multiple_of(4) {
            bytes.push(0);
        }
    }
    fn decode(bytes: &[u8]) -> io::Result<routingRule> {
        Ok(nativeRule::deserialize(&header(), bytes)?.record)
    }
    #[test]
    fn selectorsKeepNativeWidthsOrderAndUnknowns() {
        let mut bytes = base();
        bytes[1] = 16;
        bytes[2] = 24;
        bytes[7] = 99;
        bytes[8..12].copy_from_slice(&0x80000002u32.to_ne_bytes());
        attribute(&mut bytes, 1, &[198, 51, 0, 0]);
        attribute(&mut bytes, 2, &[192, 0, 2, 0]);
        for (kind, value) in [
            (6, 42u32),
            (15, 90000),
            (10, 0x80000001),
            (16, 0xff000000),
            (4, 700),
            (14, u32::MAX),
            (13, 8),
        ] {
            attribute(&mut bytes, kind, &value.to_ne_bytes());
        }
        attribute(&mut bytes, 12, &0x123456789abcdef0u64.to_be_bytes());
        attribute(
            &mut bytes,
            20,
            &[0u32.to_ne_bytes(), u32::MAX.to_ne_bytes()].concat(),
        );
        attribute(
            &mut bytes,
            23,
            &[0u16.to_ne_bytes(), 65535u16.to_ne_bytes()].concat(),
        );
        attribute(
            &mut bytes,
            24,
            &[443u16.to_ne_bytes(), 8443u16.to_ne_bytes()].concat(),
        );
        attribute(&mut bytes, 3, b"lo\0");
        attribute(&mut bytes, 17, b"eth0\0");
        attribute(&mut bytes, 19, &[1]);
        attribute(&mut bytes, 21, &[99]);
        attribute(&mut bytes, 22, &[254]);
        attribute(&mut bytes, 100, &[1, 2]);
        attribute(&mut bytes, 18, &[]);
        let value = decode(&bytes).unwrap();
        assert_eq!(value.tableId, 90000);
        assert_eq!(value.priority, Some(42));
        assert_eq!(value.nativeAction, 99);
        assert_eq!(value.nativeFlags, 0x80000002);
        assert_eq!(value.source.prefixLength, 24);
        assert_eq!(value.destination.prefixLength, 16);
        assert_eq!(value.mark, Some(0x80000001));
        assert_eq!(value.markMask, Some(0xff000000));
        assert_eq!(value.tunnelId, Some(0x123456789abcdef0));
        assert_eq!(value.userIdRange, Some(0..=u32::MAX));
        assert_eq!(value.sourcePortRange, Some(0..=65535));
        assert_eq!(value.destinationPortRange, Some(443..=8443));
        assert_eq!(value.inputInterfaceName.as_deref(), Some("lo"));
        assert_eq!(value.outputInterfaceName.as_deref(), Some("eth0"));
        assert_eq!(value.gotoPriority, Some(700));
        assert_eq!(value.suppressPrefixLength, Some(u32::MAX));
        assert_eq!(value.suppressInterfaceGroup, Some(8));
        assert_eq!(value.layer3MasterDevice, Some(true));
        assert_eq!(value.originProtocol, Some(99));
        assert_eq!(value.ipProtocol, Some(254));
        assert_eq!(value.unhandledAttributes, vec![100]);
        let value = decode(&base()).unwrap();
        assert_eq!(value.tableId, 254);
        assert_eq!(value.priority, None);
        assert_eq!(value.mark, None);
    }
    #[test]
    fn tunnelIsBigEndian64AndRejectsDuplicateOrWrongSize() {
        for flag in [0, 0x4000] {
            let mut bytes = base();
            attribute(&mut bytes, 12 | flag, &0x0102030405060708u64.to_be_bytes());
            assert_eq!(decode(&bytes).unwrap().tunnelId, Some(0x0102030405060708));
            attribute(&mut bytes, 12, &1u64.to_be_bytes());
            assert!(decode(&bytes).is_err());
        }
        for value in [&[0u8; 4][..], &[0; 7][..], &[0; 9][..]] {
            let mut bytes = base();
            attribute(&mut bytes, 12, value);
            assert!(decode(&bytes).is_err());
        }
    }
    #[test]
    fn malformedPrefixRangeDuplicatesAndFlagsFail() {
        for index in [1, 2] {
            let mut bytes = base();
            bytes[index] = 1;
            assert!(decode(&bytes).is_err());
            let mut bytes = base();
            bytes[index] = 33;
            attribute(&mut bytes, if index == 1 { 1 } else { 2 }, &[0; 4]);
            assert!(decode(&bytes).is_err());
        }
        for (kind, value) in [(6, vec![0; 4]), (15, vec![0; 4]), (3, b"lo\0".to_vec())] {
            let mut bytes = base();
            attribute(&mut bytes, kind, &value);
            attribute(&mut bytes, kind, &value);
            assert!(decode(&bytes).is_err());
        }
        for kind in [6 | 0x4000, 12 | 0x8000] {
            let mut bytes = base();
            attribute(&mut bytes, kind, &[0; 8]);
            assert!(decode(&bytes).is_err());
        }
        for kind in [23, 24] {
            let mut bytes = base();
            attribute(
                &mut bytes,
                kind,
                &[5u16.to_ne_bytes(), 4u16.to_ne_bytes()].concat(),
            );
            assert!(decode(&bytes).is_err());
        }
        let mut bytes = base();
        attribute(
            &mut bytes,
            20,
            &[5u32.to_ne_bytes(), 4u32.to_ne_bytes()].concat(),
        );
        assert!(decode(&bytes).is_err());
        let mut bytes = base();
        attribute(&mut bytes, 2, &[0; 16]);
        assert!(decode(&bytes).is_err());
    }
    #[test]
    fn nativeBoundsBooleanNamesAndHeaderAreChecked() {
        for length in 0..12 {
            assert!(decode(&base()[..length]).is_err());
        }
        for index in [5, 6] {
            let mut bytes = base();
            bytes[index] = 1;
            assert!(decode(&bytes).is_err());
        }
        for value in [
            &b""[..],
            &b"x\0y\0"[..],
            &[0xff, 0][..],
            &b"1234567890123456\0"[..],
        ] {
            let mut bytes = base();
            attribute(&mut bytes, 3, value);
            assert!(decode(&bytes).is_err());
        }
        for value in [&[2][..], &[][..], &[1, 0][..]] {
            let mut bytes = base();
            attribute(&mut bytes, 19, value);
            assert!(decode(&bytes).is_err());
        }
        let mut bytes = base();
        for _ in 0..129 {
            attribute(&mut bytes, 100, &[0]);
        }
        assert!(decode(&bytes).is_err());
        let mut bytes = base();
        bytes.extend_from_slice(&[8, 0, 6, 0, 1]);
        assert!(decode(&bytes).is_err());
        let mut wrong = header();
        wrong.message_type = 33;
        assert!(nativeRule::deserialize(&wrong, &base()).is_err());
    }
    #[test]
    fn nativeEnvelopeLimitAndIdentityRemainChecked() {
        use netlink_packet_core::NLM_F_MULTIPART;
        let identity = dumpIdentity {
            sequence: 7,
            port: 42,
            deadline: Instant::now() + std::time::Duration::from_secs(1),
        };
        let mut header = NetlinkHeader::default();
        header.flags = NLM_F_MULTIPART;
        header.sequence_number = 7;
        header.port_number = 42;
        let mut rule = RuleMessage::default();
        rule.header.family = AddressFamily::Inet;
        let mut packet = NetlinkMessage::new(
            header,
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRule(rule)),
        );
        packet.finalize();
        let mut row = vec![0; packet.buffer_len()];
        packet.serialize(&mut row);
        let mut done = NetlinkMessage::<RouteNetlinkMessage>::new(
            header,
            NetlinkPayload::Done(Default::default()),
        );
        done.finalize();
        let mut end = vec![0; done.buffer_len()];
        done.serialize(&mut end);
        let mut rows = Vec::new();
        assert_eq!(
            decodeFrames(
                &[row.clone(), row.clone(), end].concat(),
                &identity,
                &mut rows,
                1,
                |value: nativeRule| Ok(value.record)
            )
            .unwrap(),
            dumpProgress::limited
        );
        assert_eq!(rows.len(), 1);
        let mut wrong = identity;
        wrong.sequence += 1;
        assert!(
            decodeFrames(&row, &wrong, &mut rows, 1, |value: nativeRule| Ok(
                value.record
            ))
            .is_err()
        );
    }
}
