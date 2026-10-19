//! Checked native link statistics attributes; never accepts zero-padding as measured data.
#![allow(non_snake_case, non_camel_case_types)]
use super::netlink::{decodeFrames, dumpIdentity, dumpProgress, receive};
use crate::system::{counters::interfaceCounters, timeout::remaining};
use netlink_packet_core::{
    Emitable, NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST, NetlinkDeserializable, NetlinkHeader,
    NetlinkMessage, NetlinkPayload, NlasIterator,
};
use netlink_packet_route::{
    RouteNetlinkMessage,
    link::{LinkHeader, LinkMessage},
};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use std::{
    io,
    sync::atomic::{AtomicU32, Ordering},
    time::Instant,
};
#[allow(non_upper_case_globals)]
static nextSequence: AtomicU32 = AtomicU32::new(1);
struct linkCounters(interfaceCounters);
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn values(bytes: &[u8], width: usize) -> io::Result<[u64; 6]> {
    if bytes.len() < width * 8 {
        return Err(invalid("Native link counters are truncated"));
    }
    let mut result = [0; 6];
    for (output, index) in [2, 3, 4, 5, 6, 7].into_iter().enumerate() {
        let field = &bytes[index * width..(index + 1) * width];
        result[output] = if width == 8 {
            u64::from_ne_bytes(field.try_into().unwrap())
        } else {
            u64::from(u32::from_ne_bytes(field.try_into().unwrap()))
        };
    }
    Ok(result)
}
impl NetlinkDeserializable for linkCounters {
    type Error = io::Error;
    fn deserialize(header: &NetlinkHeader, payload: &[u8]) -> io::Result<Self> {
        if header.message_type != libc::RTM_NEWLINK {
            return Err(invalid("Unexpected native link-counter message"));
        }
        let link = LinkHeader::parse(payload)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if link.index == 0 {
            return Err(invalid("Zero native link index"));
        }
        let mut wide = None;
        let mut narrow = None;
        let length = link.buffer_len();
        for attribute in NlasIterator::new(&payload[length..]) {
            let attribute =
                attribute.map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            match attribute.kind() {
                7 => {
                    if narrow.is_some() {
                        return Err(invalid("Duplicate IFLA_STATS"));
                    }
                    narrow = Some(values(attribute.value(), 4)?);
                }
                23 => {
                    if wide.is_some() {
                        return Err(invalid("Duplicate IFLA_STATS64"));
                    }
                    wide = Some(values(attribute.value(), 8)?);
                }
                _ => {}
            }
        }
        let (data, bits, basis) = if let Some(data) = wide {
            (Some(data), Some(64), "linuxLinkStats64")
        } else if let Some(data) = narrow {
            (Some(data), Some(32), "linuxLinkStats32")
        } else {
            (None, None, "linuxLinkStatsUnavailable")
        };
        Ok(Self(interfaceCounters {
            interfaceIndex: link.index,
            nativeInterfaceId: None,
            receivedBytes: data.map(|v| v[0]),
            sentBytes: data.map(|v| v[1]),
            receivedErrors: data.map(|v| v[2]),
            sentErrors: data.map(|v| v[3]),
            receivedDrops: data.map(|v| v[4]),
            sentDrops: data.map(|v| v[5]),
            counterBits: bits,
            measurementBasis: basis,
        }))
    }
}
pub(crate) fn listInterfaceCounters(
    deadline: Instant,
    limit: usize,
) -> io::Result<(&'static str, Vec<interfaceCounters>, bool)> {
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
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetLink(LinkMessage::default())),
    );
    request.finalize();
    let mut bytes = vec![0; request.buffer_len()];
    request.serialize(&mut bytes);
    remaining(deadline)?;
    if socket.send(&bytes, 0)? != bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "Incomplete native link-counter query",
        ));
    }
    let mut records = Vec::new();
    let mut total = 0;
    loop {
        let bytes = receive(&socket, deadline)?;
        total += bytes.len();
        if total > 16 * 1024 * 1024 {
            return Err(invalid("Link-counter dump exceeds aggregate byte limit"));
        }
        let progress = decodeFrames(
            &bytes,
            &identity,
            &mut records,
            limit,
            |value: linkCounters| Ok(value.0),
        )?;
        remaining(deadline)?;
        match progress {
            dumpProgress::more => {}
            dumpProgress::finished => return Ok(("linuxRtnetlinkCounters", records, false)),
            dumpProgress::limited => return Ok(("linuxRtnetlinkCounters", records, true)),
        }
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    use netlink_packet_route::link::{LinkAttribute, Stats, Stats64};
    fn decode(attributes: Vec<LinkAttribute>) -> interfaceCounters {
        let mut message = LinkMessage::default();
        message.header.index = 7;
        message.attributes = attributes;
        let mut payload = vec![0; message.buffer_len()];
        message.emit(&mut payload);
        let mut header = NetlinkHeader::default();
        header.message_type = libc::RTM_NEWLINK;
        linkCounters::deserialize(&header, &payload).unwrap().0
    }
    #[test]
    fn shortAndDuplicateNativeAttributesFail() {
        use netlink_packet_core::DefaultNla;
        for attributes in [
            vec![LinkAttribute::Other(DefaultNla::new(23, vec![0; 63]))],
            vec![LinkAttribute::Other(DefaultNla::new(7, vec![0; 31]))],
            vec![
                LinkAttribute::Stats64(Stats64::default()),
                LinkAttribute::Stats64(Stats64::default()),
            ],
        ] {
            let mut message = LinkMessage::default();
            message.header.index = 7;
            message.attributes = attributes;
            let mut payload = vec![0; message.buffer_len()];
            message.emit(&mut payload);
            let mut header = NetlinkHeader::default();
            header.message_type = libc::RTM_NEWLINK;
            assert!(linkCounters::deserialize(&header, &payload).is_err());
        }
    }
    #[test]
    fn widthsPreferenceAndMissingCounters() {
        assert_eq!(decode(vec![]).receivedBytes, None);
        let mut narrow = Stats::default();
        narrow.rx_bytes = u32::MAX;
        let mut wide = Stats64::default();
        wide.rx_bytes = u64::from(u32::MAX) + 42;
        wide.tx_dropped = 9;
        let result = decode(vec![
            LinkAttribute::Stats(narrow),
            LinkAttribute::Stats64(wide),
        ]);
        assert_eq!(result.counterBits, Some(64));
        assert_eq!(result.receivedBytes, Some(wide.rx_bytes));
        assert_eq!(result.sentDrops, Some(9));
        assert_eq!(
            decode(vec![LinkAttribute::Stats(narrow)]).counterBits,
            Some(32)
        );
        assert!(values(&[0; 63], 8).is_err());
        assert!(values(&[0; 31], 4).is_err());
    }
}
