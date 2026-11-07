//! Selected kernel kind strings; opaque kind-specific data is not interpreted.
#![allow(non_snake_case, non_camel_case_types)]
use super::netlink::{decodeFrames, dumpIdentity, dumpProgress, receive};
use crate::system::{links::interfaceKind, timeout::remaining};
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
struct linkKind(interfaceKind);
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn kindText(bytes: &[u8]) -> io::Result<String> {
    let value = bytes
        .strip_suffix(&[0])
        .ok_or_else(|| invalid("Unterminated native link kind"))?;
    if value.is_empty() || value.len() > 128 || value.contains(&0) {
        return Err(invalid("Invalid native link-kind length"));
    }
    let value = std::str::from_utf8(value).map_err(|_| invalid("Invalid native link-kind UTF8"))?;
    if value.chars().any(char::is_control) {
        return Err(invalid("Control character in native link kind"));
    }
    Ok(value.into())
}
impl NetlinkDeserializable for linkKind {
    type Error = io::Error;
    fn deserialize(header: &NetlinkHeader, payload: &[u8]) -> io::Result<Self> {
        if header.message_type != libc::RTM_NEWLINK {
            return Err(invalid("Unexpected native link-kind message"));
        }
        let link = LinkHeader::parse(payload).map_err(|_| invalid("Invalid native link header"))?;
        if link.index == 0 || link.index > i32::MAX as u32 {
            return Err(invalid("Invalid native link index"));
        }
        let mut seen = false;
        let mut kind = None;
        for attribute in NlasIterator::new(&payload[link.buffer_len()..]) {
            let attribute = attribute.map_err(|_| invalid("Malformed native link attribute"))?;
            if attribute.kind() != 18 {
                continue;
            }
            if seen {
                return Err(invalid("Duplicate native link info"));
            }
            seen = true;
            for nested in NlasIterator::new(attribute.value()) {
                let nested = nested.map_err(|_| invalid("Malformed native link-info attribute"))?;
                if nested.kind() != 1 {
                    continue;
                }
                if kind.is_some() {
                    return Err(invalid("Duplicate native link kind"));
                }
                kind = Some(kindText(nested.value())?);
            }
        }
        Ok(Self(interfaceKind {
            interfaceIndex: link.index,
            nativeInterfaceId: None,
            // Upstream LinkLayerType normalizes unknown values; retain native ifi_type.
            nativeType: u32::from(u16::from_ne_bytes([payload[2], payload[3]])),
            nativeKind: kind,
            nativeTunnelType: None,
        }))
    }
}
pub(crate) fn read(deadline: Instant, limit: usize) -> io::Result<(Vec<interfaceKind>, bool)> {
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
            "Incomplete native link-kind query",
        ));
    }
    let mut records = Vec::new();
    let mut total = 0;
    let mut seen = std::collections::HashSet::new();
    loop {
        let bytes = receive(&socket, deadline)?;
        total += bytes.len();
        if total > 16 * 1024 * 1024 {
            return Err(invalid("Link-kind dump exceeds aggregate byte limit"));
        }
        let progress = decodeFrames(&bytes, &identity, &mut records, limit, |value: linkKind| {
            if !seen.insert(value.0.interfaceIndex) {
                return Err(invalid("Duplicate native interface index"));
            }
            Ok(value.0)
        })?;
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
    use netlink_packet_core::DefaultNla;
    use netlink_packet_route::link::LinkAttribute;
    fn nla(kind: u16, value: &[u8]) -> Vec<u8> {
        let length = value.len() + 4;
        let mut bytes = vec![0; (length + 3) & !3];
        bytes[..2].copy_from_slice(&(length as u16).to_ne_bytes());
        bytes[2..4].copy_from_slice(&kind.to_ne_bytes());
        bytes[4..length].copy_from_slice(value);
        bytes
    }
    fn decode(attributes: Vec<LinkAttribute>) -> io::Result<interfaceKind> {
        let mut message = LinkMessage::default();
        message.header.index = 7;
        message.header.link_layer_type = 65500u16.into();
        message.attributes = attributes;
        let mut bytes = vec![0; message.buffer_len()];
        message.emit(&mut bytes);
        bytes[2..4].copy_from_slice(&65500u16.to_ne_bytes());
        let mut header = NetlinkHeader::default();
        header.message_type = libc::RTM_NEWLINK;
        linkKind::deserialize(&header, &bytes).map(|value| value.0)
    }
    #[test]
    fn nativeUnknownKindAndMissingKindStayExplicit() {
        let missing = decode(vec![]).unwrap();
        assert_eq!(missing.nativeType, 65500);
        assert_eq!(missing.nativeKind, None);
        let mut nested = nla(1, b"future-tunnel\0");
        nested.extend(nla(2, &[7, 8, 9]));
        let record = decode(vec![LinkAttribute::Other(DefaultNla::new(18, nested))]).unwrap();
        assert_eq!(record.nativeKind.as_deref(), Some("future-tunnel"));
        assert_eq!(record.nativeTunnelType, None);
    }
    #[test]
    fn nativeStringsDuplicateAndNestedFramingFailClosed() {
        for value in [
            b"tun".to_vec(),
            vec![0],
            b"a\0b\0".to_vec(),
            b"tun\n\0".to_vec(),
            vec![255, 0],
            vec![65; 130],
        ] {
            assert!(
                decode(vec![LinkAttribute::Other(DefaultNla::new(
                    18,
                    nla(1, &value)
                ))])
                .is_err()
            );
        }
        let mut nested = nla(1, b"tun\0");
        nested.extend(nla(1, b"tap\0"));
        assert!(decode(vec![LinkAttribute::Other(DefaultNla::new(18, nested))]).is_err());
        let value = nla(1, b"tun\0");
        assert!(
            decode(vec![
                LinkAttribute::Other(DefaultNla::new(18, value.clone())),
                LinkAttribute::Other(DefaultNla::new(18, value))
            ])
            .is_err()
        );
        assert!(
            decode(vec![LinkAttribute::Other(DefaultNla::new(
                18,
                vec![1, 0, 1, 0]
            ))])
            .is_err()
        );
    }
}
