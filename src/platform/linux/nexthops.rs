//! Read-only RTM_GETNEXTHOP using shared bounded netlink framing and transport.
#![allow(non_snake_case, non_camel_case_types)]
use super::netlink::{decodeFrames, dumpIdentity, dumpProgress, receive};
use crate::system::{
    nexthops::{
        nextHopBucket, nextHopBucketSnapshot, nextHopMember, nextHopObject, nextHopSnapshot,
        resilientGroup,
    },
    timeout::remaining,
};
use netlink_packet_core::{
    NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST, NetlinkDeserializable, NetlinkHeader, NlasIterator,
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
fn word(bytes: &[u8]) -> io::Result<u32> {
    Ok(u32::from_ne_bytes(
        bytes
            .try_into()
            .map_err(|_| invalid("Invalid native next-hop word"))?,
    ))
}
fn short(bytes: &[u8]) -> io::Result<u16> {
    Ok(u16::from_ne_bytes(
        bytes
            .try_into()
            .map_err(|_| invalid("Invalid native next-hop short"))?,
    ))
}
fn readResilient(bytes: &[u8]) -> io::Result<resilientGroup> {
    let mut result = resilientGroup {
        bucketCount: None,
        idleTimerClockTicks: None,
        unbalancedTimerClockTicks: None,
        unbalancedTimeClockTicks: None,
        unhandledAttributes: Vec::new(),
    };
    let mut seen = Vec::new();
    for (index, attribute) in NlasIterator::new(bytes).enumerate() {
        if index >= 128 {
            return Err(invalid("Resilient attribute count exceeds limit"));
        }
        let attribute =
            attribute.map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let kind = attribute.kind();
        let value = attribute.value();
        if kind <= 4 {
            if attribute.nested_flag()
                || attribute.network_byte_order_flag()
                || (kind != 0 && seen.contains(&kind))
            {
                return Err(invalid(
                    "Duplicate or incorrectly flagged resilient attribute",
                ));
            }
            seen.push(kind);
        }
        match kind {
            0 => {
                if !value.is_empty() {
                    return Err(invalid("Nonempty resilient padding"));
                }
            }
            1 => {
                let count = short(value)?;
                if count == 0 {
                    return Err(invalid("Zero resilient bucket count"));
                }
                result.bucketCount = Some(count);
            }
            2 => result.idleTimerClockTicks = Some(word(value)?),
            3 => result.unbalancedTimerClockTicks = Some(word(value)?),
            4 => {
                result.unbalancedTimeClockTicks =
                    Some(u64::from_ne_bytes(value.try_into().map_err(|_| {
                        invalid("Invalid resilient 64-bit clock ticks")
                    })?))
            }
            _ => result.unhandledAttributes.push(kind),
        }
    }
    Ok(result)
}
struct nativeObject(nextHopObject);
impl NetlinkDeserializable for nativeObject {
    type Error = io::Error;
    fn deserialize(header: &NetlinkHeader, payload: &[u8]) -> io::Result<Self> {
        if header.message_type != 104 || payload.len() < 8 || payload[3] != 0 {
            return Err(invalid("Invalid native next-hop header"));
        }
        let mut record = nextHopObject {
            id: 0,
            nativeFamily: payload[0],
            nativeScope: payload[1],
            nativeProtocol: payload[2],
            nativeFlags: word(&payload[4..8])?,
            interfaceIndex: None,
            gateway: None,
            blackhole: false,
            forwardingDatabase: false,
            groupType: None,
            members: Vec::new(),
            nativeOperationFlags: None,
            resilient: None,
            unhandledAttributes: Vec::new(),
        };
        let mut seen = Vec::new();
        for (index, attribute) in NlasIterator::new(&payload[8..]).enumerate() {
            if index >= 128 {
                return Err(invalid("Next-hop attribute count exceeds limit"));
            }
            let attribute =
                attribute.map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            let kind = attribute.kind();
            let value = attribute.value();
            if matches!(kind, 1..=6 | 11 | 12 | 14) {
                if (attribute.nested_flag() && kind != 12)
                    || attribute.network_byte_order_flag()
                    || seen.contains(&kind)
                {
                    return Err(invalid(
                        "Duplicate or incorrectly flagged next-hop attribute",
                    ));
                }
                seen.push(kind);
            }
            match kind {
                1 => {
                    record.id = word(value)?;
                    if record.id == 0 {
                        return Err(invalid("Zero next-hop object ID"));
                    }
                }
                2 => {
                    if value.is_empty() || value.len() % 8 != 0 || value.len() / 8 > 4096 {
                        return Err(invalid("Invalid next-hop group size"));
                    }
                    for member in value.as_chunks::<8>().0 {
                        let id = word(&member[..4])?;
                        if id == 0 {
                            return Err(invalid("Zero next-hop member ID"));
                        }
                        record.members.push(nextHopMember {
                            id,
                            nativeWeightLow: member[4],
                            nativeWeightHigh: member[5],
                            nativeReserved: short(&member[6..8])?,
                        });
                    }
                }
                3 => record.groupType = Some(short(value)?),
                4 | 11 => {
                    if !value.is_empty() {
                        return Err(invalid("Nonempty native next-hop flag"));
                    }
                    if kind == 4 {
                        record.blackhole = true;
                    } else {
                        record.forwardingDatabase = true;
                    }
                }
                5 => {
                    let index = word(value)?;
                    if index == 0 {
                        return Err(invalid("Zero next-hop interface"));
                    }
                    record.interfaceIndex = Some(index);
                }
                6 => {
                    record.gateway = Some(match record.nativeFamily {
                        2 => IpAddr::V4(Ipv4Addr::from(
                            <[u8; 4]>::try_from(value)
                                .map_err(|_| invalid("Invalid IPv4 next-hop gateway"))?,
                        )),
                        10 => IpAddr::V6(Ipv6Addr::from(
                            <[u8; 16]>::try_from(value)
                                .map_err(|_| invalid("Invalid IPv6 next-hop gateway"))?,
                        )),
                        _ => return Err(invalid("Gateway has unsupported native family")),
                    })
                }
                12 => record.resilient = Some(readResilient(value)?),
                14 => record.nativeOperationFlags = Some(word(value)?),
                _ => record.unhandledAttributes.push(kind),
            }
        }
        if record.id == 0 {
            return Err(invalid("Missing native next-hop ID"));
        }
        if (!record.members.is_empty()
            && (record.interfaceIndex.is_some() || record.gateway.is_some() || record.blackhole))
            || (record.blackhole
                && (record.interfaceIndex.is_some()
                    || record.gateway.is_some()
                    || record.forwardingDatabase))
        {
            return Err(invalid("Conflicting native next-hop roles"));
        }
        Ok(Self(record))
    }
}
pub(crate) fn listNextHopObjects(deadline: Instant, limit: usize) -> io::Result<nextHopSnapshot> {
    let (records, truncated) = dump(106, deadline, limit, |value: nativeObject| Ok(value.0))?;
    Ok(nextHopSnapshot {
        provider: "linuxRtnetlinkNextHops",
        records,
        truncated,
    })
}
pub(crate) fn listNextHopBuckets(
    deadline: Instant,
    limit: usize,
) -> io::Result<nextHopBucketSnapshot> {
    let (records, truncated) = dump(118, deadline, limit, |value: nativeBucket| Ok(value.0))?;
    Ok(nextHopBucketSnapshot {
        provider: "linuxRtnetlinkNextHopBuckets",
        records,
        truncated,
    })
}
fn dump<I: NetlinkDeserializable, R>(
    requestType: u16,
    deadline: Instant,
    limit: usize,
    mut translate: impl FnMut(I) -> io::Result<R>,
) -> io::Result<(Vec<R>, bool)> {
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
    // The pinned route-message crate has no next-hop object envelope; UAPI header is 8 bytes.
    let mut request = [0; 24];
    request[..4].copy_from_slice(&24u32.to_ne_bytes());
    request[4..6].copy_from_slice(&requestType.to_ne_bytes());
    request[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP | NLM_F_ACK).to_ne_bytes());
    request[8..12].copy_from_slice(&identity.sequence.to_ne_bytes());
    request[12..16].copy_from_slice(&port.to_ne_bytes());
    remaining(deadline)?;
    if socket.send(&request, 0)? != request.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "Incomplete next-hop query",
        ));
    }
    let mut records = Vec::new();
    let mut receivedBytes = 0;
    loop {
        let bytes = receive(&socket, deadline)?;
        receivedBytes += bytes.len();
        if receivedBytes > 16 * 1024 * 1024 {
            return Err(invalid("Next-hop dump exceeds byte limit"));
        }
        let progress = decodeFrames(&bytes, &identity, &mut records, limit, &mut translate)?;
        remaining(deadline)?;
        match progress {
            dumpProgress::more => {}
            dumpProgress::finished => return Ok((records, false)),
            dumpProgress::limited => {
                return Ok((records, true));
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn base(family: u8) -> Vec<u8> {
        let mut bytes = vec![family, 0, 4, 0, 0, 0, 0, 0];
        attribute(&mut bytes, 1, &7u32.to_ne_bytes());
        bytes
    }
    fn attribute(bytes: &mut Vec<u8>, kind: u16, value: &[u8]) {
        bytes.extend_from_slice(&((value.len() + 4) as u16).to_ne_bytes());
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(value);
        while !bytes.len().is_multiple_of(4) {
            bytes.push(0);
        }
    }
    fn decode(bytes: &[u8]) -> io::Result<nextHopObject> {
        let mut header = NetlinkHeader::default();
        header.message_type = 104;
        Ok(nativeObject::deserialize(&header, bytes)?.0)
    }
    #[test]
    fn addressesFlagsGroupsAndUnknownEvidence() {
        for (family, value) in [
            (2, vec![192, 0, 2, 1]),
            (10, Ipv6Addr::LOCALHOST.octets().to_vec()),
        ] {
            let mut bytes = base(family);
            attribute(&mut bytes, 5, &3u32.to_ne_bytes());
            attribute(&mut bytes, 6, &value);
            let row = decode(&bytes).unwrap();
            assert_eq!(row.interfaceIndex, Some(3));
            assert_eq!(row.gateway.unwrap().is_ipv4(), family == 2);
        }
        let mut bytes = base(0);
        attribute(
            &mut bytes,
            2,
            &[
                9u32.to_ne_bytes().as_slice(),
                &[255, 3],
                &123u16.to_ne_bytes(),
            ]
            .concat(),
        );
        attribute(&mut bytes, 3, &99u16.to_ne_bytes());
        attribute(&mut bytes, 14, &0x80000000u32.to_ne_bytes());
        attribute(&mut bytes, 12 | 0x8000, &[]);
        let row = decode(&bytes).unwrap();
        assert_eq!(row.members[0].nativeWeightLow, 255);
        assert_eq!(row.members[0].nativeWeightHigh, 3);
        assert_eq!(row.members[0].nativeReserved, 123);
        assert_eq!(row.groupType, Some(99));
        assert!(row.unhandledAttributes.is_empty());
        assert!(row.resilient.is_some());
        assert_eq!(row.nativeOperationFlags, Some(0x80000000));
    }
    #[test]
    fn resilientFieldsPreserveWidthsZeroUnknownsAndRejectMalformed() {
        let mut bytes = Vec::new();
        attribute(&mut bytes, 1, &65535u16.to_ne_bytes());
        attribute(&mut bytes, 2, &0u32.to_ne_bytes());
        attribute(&mut bytes, 3, &u32::MAX.to_ne_bytes());
        attribute(&mut bytes, 4, &0x123456789abcdef0u64.to_ne_bytes());
        attribute(&mut bytes, 0, &[]);
        attribute(&mut bytes, 100 | 0x8000, &[]);
        let row = readResilient(&bytes).unwrap();
        assert_eq!(row.bucketCount, Some(65535));
        assert_eq!(row.idleTimerClockTicks, Some(0));
        assert_eq!(row.unbalancedTimerClockTicks, Some(u32::MAX));
        assert_eq!(row.unbalancedTimeClockTicks, Some(0x123456789abcdef0));
        assert_eq!(row.unhandledAttributes, vec![100]);
        assert_eq!(readResilient(&[]).unwrap().bucketCount, None);
        for (kind, value) in [
            (0, vec![1]),
            (1, vec![0, 0]),
            (1, vec![1]),
            (2, vec![1]),
            (3, vec![1]),
            (4, vec![0; 4]),
        ] {
            let mut bytes = Vec::new();
            attribute(&mut bytes, kind, &value);
            assert!(readResilient(&bytes).is_err());
        }
        for (kind, value) in [
            (1, 8u16.to_ne_bytes().to_vec()),
            (2, 0u32.to_ne_bytes().to_vec()),
            (3, 0u32.to_ne_bytes().to_vec()),
            (4, 0u64.to_ne_bytes().to_vec()),
        ] {
            let mut bytes = Vec::new();
            attribute(&mut bytes, kind, &value);
            attribute(&mut bytes, kind, &value);
            assert!(readResilient(&bytes).is_err());
            for flag in [0x8000, 0x4000] {
                let mut bytes = Vec::new();
                attribute(&mut bytes, kind | flag, &value);
                assert!(readResilient(&bytes).is_err());
            }
        }
        assert!(readResilient(&[3, 0, 1, 0]).is_err());
        let mut bytes = Vec::new();
        for _ in 0..129 {
            attribute(&mut bytes, 100, &[]);
        }
        assert!(readResilient(&bytes).is_err());
        let mut bytes = base(0);
        attribute(&mut bytes, 12, &[]);
        attribute(&mut bytes, 12, &[]);
        assert!(decode(&bytes).is_err());
        let mut bytes = base(0);
        attribute(&mut bytes, 12 | 0x4000, &[]);
        assert!(decode(&bytes).is_err());
    }
    #[test]
    fn malformedFieldsAndConflictingRolesFail() {
        for (kind, value) in [
            (1, vec![0; 4]),
            (1, vec![1]),
            (2, vec![]),
            (2, vec![1; 7]),
            (2, vec![0; 8]),
            (3, vec![0]),
            (4, vec![1]),
            (5, vec![0; 4]),
            (6, vec![0; 16]),
            (11, vec![1]),
            (14, vec![1]),
        ] {
            let mut bytes = base(2);
            attribute(&mut bytes, kind, &value);
            assert!(decode(&bytes).is_err(), "kind {kind}");
        }
        for kind in [1, 2, 3, 4, 5, 6, 11, 14] {
            let mut bytes = base(2);
            attribute(&mut bytes, kind | 0x8000, &[]);
            assert!(decode(&bytes).is_err());
        }
        let mut bytes = base(2);
        attribute(&mut bytes, 4, &[]);
        attribute(&mut bytes, 5, &1u32.to_ne_bytes());
        assert!(decode(&bytes).is_err());
        for (kind, value) in [
            (3, 0u16.to_ne_bytes().to_vec()),
            (4, vec![]),
            (5, 1u32.to_ne_bytes().to_vec()),
            (6, vec![192, 0, 2, 1]),
            (11, vec![]),
            (14, 0u32.to_ne_bytes().to_vec()),
        ] {
            let mut bytes = base(2);
            attribute(&mut bytes, kind, &value);
            attribute(&mut bytes, kind, &value);
            assert!(decode(&bytes).is_err());
        }
        let mut header = NetlinkHeader::default();
        header.message_type = 106;
        assert!(nativeObject::deserialize(&header, &base(2)).is_err());
        let mut bytes = base(2);
        bytes[3] = 1;
        assert!(decode(&bytes).is_err());
        assert!(decode(&[0; 7]).is_err());
        assert!(decode(&[0; 8]).is_err());
        let mut bytes = base(2);
        bytes.extend_from_slice(&[3, 0, 7, 0]);
        assert!(decode(&bytes).is_err());
        let mut bytes = base(2);
        for _ in 0..128 {
            attribute(&mut bytes, 100, &[]);
        }
        assert!(decode(&bytes).is_err());
    }
}

struct nativeBucket(nextHopBucket);
impl NetlinkDeserializable for nativeBucket {
    type Error = io::Error;
    fn deserialize(header: &NetlinkHeader, payload: &[u8]) -> io::Result<Self> {
        if header.message_type != 116 || payload.len() < 8 || payload[3] != 0 {
            return Err(invalid("Invalid native bucket header"));
        }
        let mut row = nextHopBucket {
            groupId: 0,
            index: 0,
            nextHopId: 0,
            idleTimeClockTicks: None,
            nativeFamily: payload[0],
            nativeScope: payload[1],
            nativeProtocol: payload[2],
            nativeFlags: word(&payload[4..8])?,
            unhandledAttributes: Vec::new(),
            unhandledBucketAttributes: Vec::new(),
        };
        let mut seen = Vec::new();
        for (position, attr) in NlasIterator::new(&payload[8..]).enumerate() {
            if position >= 128 {
                return Err(invalid("Too many bucket attributes"));
            }
            let attr = attr.map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            let kind = attr.kind();
            if matches!(kind, 1 | 13) {
                if seen.contains(&kind)
                    || attr.network_byte_order_flag()
                    || (kind == 1 && attr.nested_flag())
                {
                    return Err(invalid("Duplicate or incorrectly flagged bucket attribute"));
                }
                seen.push(kind);
            }
            match kind {
                1 => row.groupId = word(attr.value())?,
                13 => {
                    let mut nestedSeen = Vec::new();
                    for (position, item) in NlasIterator::new(attr.value()).enumerate() {
                        if position >= 128 {
                            return Err(invalid("Too many nested bucket attributes"));
                        }
                        let item =
                            item.map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                        let kind = item.kind();
                        if kind <= 3 {
                            if item.nested_flag()
                                || item.network_byte_order_flag()
                                || (kind != 0 && nestedSeen.contains(&kind))
                            {
                                return Err(invalid(
                                    "Duplicate or incorrectly flagged bucket field",
                                ));
                            }
                            nestedSeen.push(kind);
                        }
                        match kind {
                            0 if !item.value().is_empty() => {
                                return Err(invalid("Nonempty bucket padding"));
                            }
                            0 => (),
                            1 => row.index = short(item.value())?,
                            2 => {
                                row.idleTimeClockTicks = Some(u64::from_ne_bytes(
                                    item.value()
                                        .try_into()
                                        .map_err(|_| invalid("Invalid bucket idle time"))?,
                                ))
                            }
                            3 => row.nextHopId = word(item.value())?,
                            _ => row.unhandledBucketAttributes.push(kind),
                        }
                    }
                    if !nestedSeen.contains(&1) || !nestedSeen.contains(&3) {
                        return Err(invalid("Missing bucket index or assignment"));
                    }
                }
                _ => row.unhandledAttributes.push(kind),
            }
        }
        if row.groupId == 0 || row.nextHopId == 0 || !seen.contains(&13) {
            return Err(invalid("Missing or zero bucket identity"));
        }
        Ok(Self(row))
    }
}

#[cfg(test)]
mod bucketChecks {
    use super::*;
    fn attribute(bytes: &mut Vec<u8>, kind: u16, value: &[u8]) {
        bytes.extend(((value.len() + 4) as u16).to_ne_bytes());
        bytes.extend(kind.to_ne_bytes());
        bytes.extend(value);
        while !bytes.len().is_multiple_of(4) {
            bytes.push(0);
        }
    }
    fn decode(fields: &[(u16, Vec<u8>)]) -> io::Result<nextHopBucket> {
        let mut nested = Vec::new();
        for (kind, value) in fields {
            attribute(&mut nested, *kind, value);
        }
        let mut bytes = vec![0; 8];
        attribute(&mut bytes, 1, &9u32.to_ne_bytes());
        attribute(&mut bytes, 13 | 0x8000, &nested);
        let mut header = NetlinkHeader::default();
        header.message_type = 116;
        Ok(nativeBucket::deserialize(&header, &bytes)?.0)
    }
    #[test]
    fn bucketFieldsPreserveUnitsZeroIndexAndUnknowns() {
        let row = decode(&[
            (1, 0u16.to_ne_bytes().to_vec()),
            (2, u64::MAX.to_ne_bytes().to_vec()),
            (3, 7u32.to_ne_bytes().to_vec()),
            (0, vec![]),
            (77, vec![1]),
        ])
        .unwrap();
        assert_eq!((row.groupId, row.index, row.nextHopId), (9, 0, 7));
        assert_eq!(row.idleTimeClockTicks, Some(u64::MAX));
        assert_eq!(row.unhandledBucketAttributes, vec![77]);
    }
    #[test]
    fn malformedBucketFieldsAreRejected() {
        let good = vec![
            (1, 0u16.to_ne_bytes().to_vec()),
            (3, 7u32.to_ne_bytes().to_vec()),
        ];
        assert!(decode(&good).unwrap().idleTimeClockTicks.is_none());
        for fields in [vec![], vec![good[0].clone()], vec![good[1].clone()]] {
            assert!(decode(&fields).is_err());
        }
        for (kind, value) in [
            (1, vec![0]),
            (2, vec![0; 4]),
            (3, vec![0; 8]),
            (0, vec![1]),
            (1 | 0x8000, vec![0; 2]),
            (3 | 0x4000, vec![0; 4]),
        ] {
            let mut fields = good.clone();
            fields.push((kind, value));
            assert!(decode(&fields).is_err());
        }
        for field in &good {
            let mut fields = good.clone();
            fields.push(field.clone());
            assert!(decode(&fields).is_err());
        }
        assert!(decode(&[(1, vec![0; 2]), (3, vec![0; 4])]).is_err());
    }
}
