//! Explicit RTM_SETLINK MTU or masked administrative state, with checked kernel acknowledgement.
#![allow(non_snake_case)]
use super::netlink::receive;
use crate::{control::interfaces::finishInterfaceChange, system::timeout::remaining};
use netlink_packet_core::{
    NLM_F_ACK, NLM_F_DUMP_INTR, NLM_F_MULTIPART, NLM_F_REQUEST, NetlinkBuffer, NetlinkHeader,
    NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::{
    RouteNetlinkMessage,
    link::{LinkAttribute, LinkFlags, LinkMessage},
};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use std::{io, time::Instant};
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid native change acknowledgement",
    )
}
fn mtuLink(index: u32, mtu: u32) -> LinkMessage {
    let mut link = LinkMessage::default();
    link.header.index = index;
    link.attributes.push(LinkAttribute::Mtu(mtu));
    link
}
fn adminLink(index: u32, enabled: bool) -> LinkMessage {
    let mut link = LinkMessage::default();
    link.header.index = index;
    link.header.change_mask = LinkFlags::Up;
    if enabled {
        link.header.flags = LinkFlags::Up;
    }
    link
}
#[cfg(test)]
fn request(link: LinkMessage, port: u32) -> Vec<u8> {
    messageRequest(RouteNetlinkMessage::SetLink(link), port, 0)
}
fn messageRequest(message: RouteNetlinkMessage, port: u32, extraFlags: u16) -> Vec<u8> {
    let mut header = NetlinkHeader::default();
    header.flags = NLM_F_REQUEST | NLM_F_ACK | extraFlags;
    header.sequence_number = 1;
    header.port_number = port;
    let mut packet = NetlinkMessage::new(header, NetlinkPayload::InnerMessage(message));
    packet.finalize();
    let mut bytes = vec![0; packet.buffer_len()];
    packet.serialize(&mut bytes);
    bytes
}
fn echoedRequestMatches(echo: &[u8], sent: &[u8]) -> bool {
    if sent.get(..16) == Some(echo) {
        return true;
    }
    let Ok(packet) = NetlinkMessage::<RouteNetlinkMessage>::deserialize(sent) else {
        return false;
    };
    if packet.header.flags
        != NLM_F_REQUEST
            | NLM_F_ACK
            | netlink_packet_core::NLM_F_CREATE
            | netlink_packet_core::NLM_F_EXCL
    {
        return false;
    }
    let NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(route)) = packet.payload else {
        return false;
    };
    if route.header.address_family != netlink_packet_route::AddressFamily::Inet6
        || !route.attributes.iter().any(|value| {
            matches!(
                value,
                netlink_packet_route::route::RouteAttribute::MultiPath(_)
            )
        })
    {
        return false;
    }
    // IPv6 multipath insertion clears EXCL in the echoed header after its first member.
    let mut expected = sent[..16].to_vec();
    expected[6..8]
        .copy_from_slice(&(packet.header.flags & !netlink_packet_core::NLM_F_EXCL).to_ne_bytes());
    echo == expected
}
fn acknowledge(bytes: &[u8], sent: &[u8], port: u32) -> io::Result<()> {
    let frame = NetlinkBuffer::new_checked(bytes).map_err(|_| invalid())?;
    let length = frame.length() as usize;
    if length < 36
        || bytes.len() != ((length + 3) & !3)
        || frame.message_type() != 2
        || frame.sequence_number() != 1
        || ![0, port].contains(&frame.port_number())
        || frame.flags() & (NLM_F_MULTIPART | NLM_F_DUMP_INTR) != 0
        || !echoedRequestMatches(&bytes[20..36], sent)
    {
        return Err(invalid());
    }
    let code = i32::from_ne_bytes(bytes[16..20].try_into().map_err(|_| invalid())?);
    if code == 0 {
        return Ok(());
    }
    let errno = code
        .checked_neg()
        .filter(|code| *code > 0)
        .ok_or_else(invalid)?;
    Err(io::Error::from_raw_os_error(errno))
}
pub(crate) fn setMtu(deadline: Instant, index: u32, mtu: u32) -> io::Result<()> {
    applyMessage(
        deadline,
        RouteNetlinkMessage::SetLink(mtuLink(index, mtu)),
        0,
    )
}
pub(crate) fn setAdminState(deadline: Instant, index: u32, enabled: bool) -> io::Result<()> {
    applyMessage(
        deadline,
        RouteNetlinkMessage::SetLink(adminLink(index, enabled)),
        0,
    )
}
pub(super) fn applyMessage(
    deadline: Instant,
    message: RouteNetlinkMessage,
    extraFlags: u16,
) -> io::Result<()> {
    applyRequest(deadline, |port| messageRequest(message, port, extraFlags))
}
pub(super) fn applyRequest(
    deadline: Instant,
    request: impl FnOnce(u32) -> Vec<u8>,
) -> io::Result<()> {
    let mut attempted = false;
    let mut acknowledged = false;
    let result = (|| {
        remaining(deadline)?;
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        let port = socket.bind_auto()?.port_number();
        socket.connect(&SocketAddr::new(0, 0))?;
        socket.set_non_blocking(true)?;
        let bytes = request(port);
        remaining(deadline)?;
        // Mark before dispatch: a failed/late transport result cannot establish no change.
        attempted = true;
        if socket.send(&bytes, 0)? != bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "Incomplete native change request",
            ));
        }
        let reply = receive(&socket, deadline)?;
        acknowledge(&reply, &bytes, port)?;
        acknowledged = true;
        drop(socket);
        remaining(deadline)?;
        Ok(())
    })();
    finishInterfaceChange(deadline, result, attempted, acknowledged)
}
#[cfg(test)]
mod checks {
    use super::*;
    fn reply(sent: &[u8], code: i32) -> Vec<u8> {
        let mut bytes = vec![0; 36];
        bytes[0..4].copy_from_slice(&36u32.to_ne_bytes());
        bytes[4..6].copy_from_slice(&2u16.to_ne_bytes());
        bytes[8..12].copy_from_slice(&1u32.to_ne_bytes());
        bytes[12..16].copy_from_slice(&41u32.to_ne_bytes());
        bytes[16..20].copy_from_slice(&code.to_ne_bytes());
        bytes[20..36].copy_from_slice(&sent[..16]);
        bytes
    }
    #[test]
    fn onlyMtuAttributeAndNoFlagChanges() {
        let bytes = request(mtuLink(7, 1400), 41);
        let packet = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&bytes).unwrap();
        assert_eq!(packet.header.flags, NLM_F_REQUEST | NLM_F_ACK);
        match packet.payload {
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::SetLink(link)) => {
                assert_eq!(link.header.index, 7);
                assert_eq!(link.header.flags.bits(), 0);
                assert_eq!(link.header.change_mask.bits(), 0);
                assert_eq!(link.attributes, vec![LinkAttribute::Mtu(1400)]);
            }
            _ => panic!("incorrect native operation"),
        }
    }
    #[test]
    fn acknowledgementRequiresKernelRequestIdentityAndValidErrno() {
        let sent = request(mtuLink(7, 1400), 41);
        let good = reply(&sent, 0);
        acknowledge(&good, &sent, 41).unwrap();
        for offset in [0, 4, 8, 12, 20, 24, 28, 32] {
            let mut bad = good.clone();
            bad[offset] ^= 1;
            assert!(acknowledge(&bad, &sent, 41).is_err());
        }
        for code in [1, i32::MIN] {
            assert_eq!(
                acknowledge(&reply(&sent, code), &sent, 41)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
        assert_eq!(
            acknowledge(&reply(&sent, -libc::EPERM), &sent, 41)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EPERM)
        );
        for length in 0..36 {
            assert!(acknowledge(&good[..length], &sent, 41).is_err());
        }
        let mut duplicate = good.clone();
        duplicate.extend_from_slice(&good);
        assert!(acknowledge(&duplicate, &sent, 41).is_err());
    }
}

#[cfg(test)]
mod adminChecks {
    use super::*;
    #[test]
    fn adminFlagMaskChangesOnlyUpAndCarriesNoAttributes() {
        for enabled in [false, true] {
            let bytes = request(adminLink(7, enabled), 41);
            let packet = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&bytes).unwrap();
            assert_eq!(packet.header.flags, NLM_F_REQUEST | NLM_F_ACK);
            let NetlinkPayload::InnerMessage(RouteNetlinkMessage::SetLink(link)) = packet.payload
            else {
                panic!("wrong operation")
            };
            assert_eq!(link.header.index, 7);
            assert_eq!(link.header.change_mask, LinkFlags::Up);
            assert_eq!(link.header.flags.contains(LinkFlags::Up), enabled);
            assert_eq!(link.header.flags.bits() & !LinkFlags::Up.bits(), 0);
            assert!(link.attributes.is_empty());
        }
    }
}

#[cfg(test)]
mod multipathAckChecks {
    use super::*;
    use netlink_packet_route::{
        AddressFamily,
        route::{RouteAttribute, RouteMessage, RouteNextHop},
    };
    #[test]
    fn onlyIpv6MultipathExclusiveEchoMayClearExclusive() {
        for ipv6 in [false, true] {
            for multipath in [false, true] {
                let mut route = RouteMessage::default();
                route.header.address_family = if ipv6 {
                    AddressFamily::Inet6
                } else {
                    AddressFamily::Inet
                };
                if multipath {
                    route
                        .attributes
                        .push(RouteAttribute::MultiPath(vec![RouteNextHop::default()]));
                }
                let sent = messageRequest(
                    RouteNetlinkMessage::NewRoute(route),
                    41,
                    netlink_packet_core::NLM_F_CREATE | netlink_packet_core::NLM_F_EXCL,
                );
                let mut echo = sent[..16].to_vec();
                echo[6..8].copy_from_slice(
                    &(NLM_F_REQUEST | NLM_F_ACK | netlink_packet_core::NLM_F_CREATE).to_ne_bytes(),
                );
                assert_eq!(echoedRequestMatches(&echo, &sent), ipv6 && multipath);
                echo[8] ^= 1;
                assert!(!echoedRequestMatches(&echo, &sent));
            }
        }
    }
}
