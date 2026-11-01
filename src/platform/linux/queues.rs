//! Bounded native qdisc identities; kind-specific options remain opaque.
#![allow(non_camel_case_types, non_snake_case)]
use super::netlink::{decodeFrames, dumpIdentity, dumpProgress, receive};
use crate::system::{queues::queueDiscipline, timeout::remaining};
use netlink_packet_core::{
    NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST, NetlinkDeserializable, NetlinkHeader, NetlinkMessage,
    NetlinkPayload, NlasIterator,
};
use netlink_packet_route::{RouteNetlinkMessage, tc::TcMessage};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use std::{
    io,
    sync::atomic::{AtomicU32, Ordering},
    time::Instant,
};
#[allow(non_upper_case_globals)]
static nextSequence: AtomicU32 = AtomicU32::new(1);
struct nativeQueue(queueDiscipline);
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
impl NetlinkDeserializable for nativeQueue {
    type Error = io::Error;
    fn deserialize(header: &NetlinkHeader, payload: &[u8]) -> io::Result<Self> {
        if header.message_type != libc::RTM_NEWQDISC || payload.len() < 20 {
            return Err(invalid("Invalid native queue header"));
        }
        let index = i32::from_ne_bytes(payload[4..8].try_into().unwrap());
        if index <= 0 {
            return Err(invalid("Invalid queue interface index"));
        }
        let mut kind = None;
        let mut options = None;
        let mut unmodeled = Vec::new();
        let mut counters = None;
        let mut statsSeen = false;
        for attribute in NlasIterator::new(&payload[20..]) {
            let attribute = attribute.map_err(|_| invalid("Malformed queue attribute"))?;
            if attribute.kind() == 1 {
                if kind.is_some() {
                    return Err(invalid("Duplicate queue kind"));
                }
                let value = attribute
                    .value()
                    .strip_suffix(&[0])
                    .ok_or_else(|| invalid("Unterminated queue kind"))?;
                if value.is_empty() || value.len() > 128 || value.contains(&0) {
                    return Err(invalid("Invalid queue kind length"));
                }
                let value =
                    std::str::from_utf8(value).map_err(|_| invalid("Invalid queue kind UTF8"))?;
                if value.chars().any(char::is_control) {
                    return Err(invalid("Control in queue kind"));
                }
                kind = Some(value.to_owned());
            } else if attribute.kind() == 2 {
                if options.replace(attribute.value().to_vec()).is_some() {
                    return Err(invalid("Duplicate queue options"));
                }
                unmodeled.push(2);
            } else if attribute.kind() == 7 {
                if statsSeen {
                    return Err(invalid("Duplicate queue statistics"));
                }
                statsSeen = true;
                for (index, nested) in NlasIterator::new(attribute.value()).enumerate() {
                    if index == 256 {
                        return Err(invalid("Too many nested queue statistics"));
                    }
                    let nested = nested.map_err(|_| invalid("Malformed queue statistics"))?;
                    if nested.kind() == 3 {
                        let bytes = nested.value();
                        if counters.is_some() || bytes.len() != 20 {
                            return Err(invalid("Invalid or duplicate queue counters"));
                        }
                        let number = |offset| {
                            u32::from_ne_bytes(bytes[offset..offset + 4].try_into().unwrap())
                        };
                        counters = Some(crate::system::queues::queueCounters {
                            queuedPackets: number(0),
                            backlogBytes: number(4),
                            droppedPackets: number(8),
                            requeues: number(12),
                            overlimits: number(16),
                        });
                    }
                }
                // Other nested statistics, including rate estimates, remain unmodeled.
                if unmodeled.len() == 256 {
                    return Err(invalid("Too many queue attributes"));
                }
                unmodeled.push(7);
            } else {
                if unmodeled.len() == 256 {
                    return Err(invalid("Too many queue attributes"));
                }
                unmodeled.push(attribute.kind());
            }
        }
        let priorityBands = if kind.as_deref() == Some("prio") {
            options.as_deref().map(decodePriorityBands).transpose()?
        } else {
            None
        };
        let fifoCapacity = match (kind.as_deref(), options.as_deref()) {
            (Some(kind @ ("pfifo" | "bfifo")), Some(bytes)) => {
                Some(decodeFifoCapacity(kind, bytes)?)
            }
            _ => None,
        };
        let fairQueue = if kind.as_deref() == Some("fq_codel") {
            options.as_deref().map(decodeFairQueue).transpose()?
        } else {
            None
        };
        if priorityBands.is_some()
            || fifoCapacity.is_some()
            || fairQueue
                .as_ref()
                .is_some_and(|settings| settings.unknownAttributes.is_empty())
        {
            unmodeled.retain(|kind| *kind != 2);
        }
        Ok(Self(queueDiscipline {
            priorityBands,
            fairQueue,
            fifoCapacity,
            interfaceIndex: index as u32,
            nativeFamily: payload[0],
            nativeHandle: u32::from_ne_bytes(payload[8..12].try_into().unwrap()),
            nativeParent: u32::from_ne_bytes(payload[12..16].try_into().unwrap()),
            nativeInfo: u32::from_ne_bytes(payload[16..20].try_into().unwrap()),
            nativeKind: kind,
            counters,
            unmodeledAttributes: unmodeled,
        }))
    }
}
pub(crate) fn read(deadline: Instant, limit: usize) -> io::Result<(Vec<queueDiscipline>, bool)> {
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
    let mut header = NetlinkHeader::default();
    header.sequence_number = identity.sequence;
    header.port_number = port;
    header.flags = NLM_F_REQUEST | NLM_F_DUMP | NLM_F_ACK;
    let mut request = NetlinkMessage::new(
        header,
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetQueueDiscipline(TcMessage::default())),
    );
    request.finalize();
    let mut bytes = vec![0; request.buffer_len()];
    request.serialize(&mut bytes);
    remaining(deadline)?;
    if socket.send(&bytes, 0)? != bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "Incomplete native queue query",
        ));
    }
    let mut records = Vec::new();
    let mut total = 0;
    let mut seen = std::collections::HashSet::new();
    loop {
        let bytes = receive(&socket, deadline)?;
        total += bytes.len();
        if total > 16 * 1024 * 1024 {
            return Err(invalid("Queue dump exceeds aggregate byte limit"));
        }
        let progress = decodeFrames(
            &bytes,
            &identity,
            &mut records,
            limit,
            |value: nativeQueue| {
                if !seen.insert((
                    value.0.interfaceIndex,
                    value.0.nativeParent,
                    value.0.nativeHandle,
                )) {
                    return Err(invalid("Duplicate native queue identity"));
                }
                Ok(value.0)
            },
        )?;
        remaining(deadline)?;
        match progress {
            dumpProgress::more => {}
            dumpProgress::finished => return Ok((records, false)),
            dumpProgress::limited => return Ok((records, true)),
        }
    }
}

#[cfg(test)]
mod checks {
    use super::*;
    fn decode(tail: &[u8]) -> io::Result<queueDiscipline> {
        let mut payload = vec![0; 20];
        payload[4..8].copy_from_slice(&7i32.to_ne_bytes());
        payload[8..12].copy_from_slice(&0x12340000u32.to_ne_bytes());
        payload[12..16].copy_from_slice(&u32::MAX.to_ne_bytes());
        payload.extend_from_slice(tail);
        let mut header = NetlinkHeader::default();
        header.message_type = libc::RTM_NEWQDISC;
        Ok(nativeQueue::deserialize(&header, &payload)?.0)
    }
    fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        let length = value.len() + 4;
        let mut data = vec![0; (length + 3) & !3];
        data[..2].copy_from_slice(&(length as u16).to_ne_bytes());
        data[2..4].copy_from_slice(&kind.to_ne_bytes());
        data[4..length].copy_from_slice(value);
        data
    }
    #[test]
    fn rawAndUnknown() {
        let mut data = attribute(1, b"future-queue\0");
        data.extend(attribute(777, &[1, 2]));
        let row = decode(&data).unwrap();
        assert_eq!(row.nativeKind.as_deref(), Some("future-queue"));
        assert_eq!(row.nativeHandle, 0x12340000);
        assert_eq!(row.nativeParent, u32::MAX);
        assert_eq!(row.unmodeledAttributes, [777]);
        assert!(decode(&[]).unwrap().nativeKind.is_none());
    }
    #[test]
    fn queueCountersPreserveUnitsAndUnknowns() {
        let bytes: Vec<u8> = [2u32, 300, 4, 5, 6]
            .into_iter()
            .flat_map(u32::to_ne_bytes)
            .collect();
        let mut nested = attribute(3, &bytes);
        nested.extend(attribute(777, &[9]));
        let row = decode(&attribute(7 | 0x8000, &nested)).unwrap();
        let counters = row.counters.unwrap();
        assert_eq!(
            (
                counters.queuedPackets,
                counters.backlogBytes,
                counters.droppedPackets,
                counters.requeues,
                counters.overlimits
            ),
            (2, 300, 4, 5, 6)
        );
        assert_eq!(row.unmodeledAttributes, [7]);
        assert!(decode(&[]).unwrap().counters.is_none());
        assert!(decode(&attribute(7, &attribute(3, &bytes[..19]))).is_err());
        let mut duplicate = attribute(3, &bytes);
        duplicate.extend(attribute(3, &bytes));
        assert!(decode(&attribute(7, &duplicate)).is_err());
        let mut duplicate = attribute(7, &[]);
        duplicate.extend(attribute(7, &[]));
        assert!(decode(&duplicate).is_err());
        assert!(decode(&attribute(7, &[3, 0, 3, 0])).is_err());
    }
    #[test]
    fn malformed() {
        for value in [b"".as_slice(), b"bad", b"a\0b\0", b"a\n\0"] {
            assert!(decode(&attribute(1, value)).is_err());
        }
        let mut duplicate = attribute(1, b"a\0");
        duplicate.extend(attribute(1, b"b\0"));
        assert!(decode(&duplicate).is_err());
        assert!(decode(&[3, 0, 1, 0]).is_err());
    }
}

fn decodePriorityBands(
    bytes: &[u8],
) -> io::Result<crate::system::queues::priorityBandConfiguration> {
    if bytes.len() != 20 {
        return Err(invalid("Invalid PRIO options length"));
    }
    let bands = i32::from_ne_bytes(bytes[..4].try_into().unwrap());
    if !(2..=16).contains(&bands) || bytes[4..].iter().any(|band| i32::from(*band) >= bands) {
        return Err(invalid("Invalid PRIO bands/map"));
    }
    Ok(crate::system::queues::priorityBandConfiguration {
        bands: bands as u8,
        priorityMap: bytes[4..].try_into().unwrap(),
    })
}
#[cfg(test)]
mod priorityOptionChecks {
    use super::*;
    #[test]
    fn nativeOptionsValidateLengthBandsAndMap() {
        let mut bytes = 3i32.to_ne_bytes().to_vec();
        bytes.extend([1; 16]);
        assert_eq!(decodePriorityBands(&bytes).unwrap().bands, 3);
        assert!(decodePriorityBands(&bytes[..19]).is_err());
        bytes[4] = 3;
        assert!(decodePriorityBands(&bytes).is_err());
        bytes[..4].copy_from_slice(&1i32.to_ne_bytes());
        assert!(decodePriorityBands(&bytes).is_err());
    }
}

fn decodeFifoCapacity(kind: &str, bytes: &[u8]) -> io::Result<crate::system::queues::fifoCapacity> {
    let bytes: [u8; 4] = bytes
        .try_into()
        .map_err(|_| invalid("Invalid FIFO options length"))?;
    let limit = u32::from_ne_bytes(bytes);
    match kind {
        "pfifo" => Ok(crate::system::queues::fifoCapacity::packets(limit)),
        "bfifo" => Ok(crate::system::queues::fifoCapacity::bytes(limit)),
        _ => Err(invalid("Unknown FIFO unit")),
    }
}
#[cfg(test)]
mod fifoOptionChecks {
    use super::*;
    use crate::system::queues::fifoCapacity;
    #[test]
    fn fifoLimitsPreserveUnitsZeroAndWidth() {
        for limit in [0, 64, u32::MAX] {
            assert_eq!(
                decodeFifoCapacity("pfifo", &limit.to_ne_bytes()).unwrap(),
                fifoCapacity::packets(limit)
            );
            assert_eq!(
                decodeFifoCapacity("bfifo", &limit.to_ne_bytes()).unwrap(),
                fifoCapacity::bytes(limit)
            );
        }
        for bytes in [&[][..], &[0; 3][..], &[0; 5][..]] {
            assert!(decodeFifoCapacity("pfifo", bytes).is_err());
        }
    }
}

fn decodeFairQueue(bytes: &[u8]) -> io::Result<crate::system::queues::fairQueueConfiguration> {
    let mut settings = crate::system::queues::fairQueueConfiguration::default();
    let mut seen = std::collections::HashSet::new();
    for attribute in NlasIterator::new(bytes) {
        let attribute = attribute.map_err(|_| invalid("Malformed FQ-CoDel options"))?;
        let kind = attribute.kind();
        if seen.len() == 256 || !seen.insert(kind) {
            return Err(invalid("Excessive or duplicate FQ-CoDel option"));
        }
        if ![1, 2, 3, 4, 9].contains(&kind) {
            settings.unknownAttributes.push(kind);
            continue;
        }
        let value = u32::from_ne_bytes(
            attribute
                .value()
                .try_into()
                .map_err(|_| invalid("Invalid FQ-CoDel value length"))?,
        );
        match kind {
            1 => settings.targetMicros = Some(value),
            2 => settings.packetLimit = Some(value),
            3 => settings.intervalMicros = Some(value),
            4 => {
                if value > 1 {
                    return Err(invalid("Invalid FQ-CoDel ECN boolean"));
                }
                settings.ecn = Some(value != 0);
            }
            9 => settings.memoryLimitBytes = Some(value),
            _ => unreachable!(),
        }
    }
    Ok(settings)
}
#[cfg(test)]
mod fairOptionChecks {
    use super::*;
    #[test]
    fn optionsPreserveUnknownsAndRejectAmbiguousValues() {
        fn attr(kind: u16, value: u32) -> Vec<u8> {
            [
                8u16.to_ne_bytes().as_slice(),
                kind.to_ne_bytes().as_slice(),
                value.to_ne_bytes().as_slice(),
            ]
            .concat()
        }
        let settings = decodeFairQueue(&[attr(1, 5000), attr(4, 0), attr(99, 7)].concat()).unwrap();
        assert_eq!(settings.targetMicros, Some(5000));
        assert_eq!(settings.ecn, Some(false));
        assert_eq!(settings.packetLimit, None);
        assert_eq!(settings.unknownAttributes, [99]);
        assert!(decodeFairQueue(&[attr(1, 1), attr(1, 2)].concat()).is_err());
        assert!(decodeFairQueue(&attr(4, 2)).is_err());
        assert!(decodeFairQueue(&attr(1, 1)[..7]).is_err());
    }
}
