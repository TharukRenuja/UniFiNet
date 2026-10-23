//! NETLINK_SOCK_DIAG snapshot with explicit dump integrity and resource bounds.
#![allow(non_snake_case, non_camel_case_types)]
#[cfg(test)]
use super::netlink::waitReadable;
use super::netlink::{decodeFrames, dumpIdentity, dumpProgress, receive};
use crate::system::sockets::{
    addressFamily, remaining, socketEndpoint, socketProtocol, socketRecord, socketSnapshot,
    tcpState,
};
use netlink_packet_core::{
    NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST, NetlinkHeader, NetlinkMessage, NetlinkPayload,
};
use netlink_packet_sock_diag::{
    SockDiagMessage,
    constants::*,
    inet::{ExtensionFlags, InetRequest, InetResponse, SocketId, StateFlags},
};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_SOCK_DIAG};
use std::{
    io,
    sync::atomic::{AtomicU32, Ordering},
    time::Instant,
};

#[allow(non_upper_case_globals)]
static nextSequence: AtomicU32 = AtomicU32::new(1);
struct dumpQuery {
    family: u8,
    protocol: socketProtocol,
    sequence: u32,
    port: u32,
    deadline: Instant,
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn state(code: u8) -> tcpState {
    match code {
        TCP_ESTABLISHED => tcpState::established,
        TCP_SYN_SENT => tcpState::synSent,
        TCP_SYN_RECV => tcpState::synReceived,
        TCP_FIN_WAIT1 => tcpState::finWait1,
        TCP_FIN_WAIT2 => tcpState::finWait2,
        TCP_TIME_WAIT => tcpState::timeWait,
        TCP_CLOSE => tcpState::closed,
        TCP_CLOSE_WAIT => tcpState::closeWait,
        TCP_LAST_ACK => tcpState::lastAck,
        TCP_LISTEN => tcpState::listening,
        TCP_CLOSING => tcpState::closing,
        _ => tcpState::unknown,
    }
}
fn translate(response: InetResponse, query: &dumpQuery) -> io::Result<socketRecord> {
    let header = response.header;
    let id = header.socket_id;
    if header.family != query.family
        || id.source_address.is_ipv4() != (query.family == AF_INET)
        || id.destination_address.is_ipv4() != (query.family == AF_INET)
    {
        return Err(invalid("Socket reply address family mismatch"));
    }
    let low = u32::from_ne_bytes(id.cookie[..4].try_into().unwrap());
    let high = u32::from_ne_bytes(id.cookie[4..].try_into().unwrap());
    let cookie = (u64::from(high) << 32) | u64::from(low);
    let peer = if id.destination_address.is_unspecified() && id.destination_port == 0 {
        None
    } else {
        Some(socketEndpoint {
            address: id.destination_address,
            port: id.destination_port,
            scopeId: None,
        })
    };
    Ok(socketRecord {
        processAssociations: None,
        localEndpoint: socketEndpoint {
            address: id.source_address,
            port: id.source_port,
            scopeId: None,
        },
        remoteEndpoint: peer,
        tcpState: (query.protocol == socketProtocol::tcp).then(|| state(header.state)),
        nativeState: Some(u32::from(header.state)),
        interfaceIndex: (id.interface_id != 0).then_some(id.interface_id),
        nativeCookie: (cookie != 0 && cookie != u64::MAX).then_some(cookie),
        nativeInode: (header.inode != 0).then_some(u64::from(header.inode)),
        nativeUid: (header.inode != 0 || header.uid != 0).then_some(header.uid),
    })
}
fn decodeDatagram(
    data: &[u8],
    query: &dumpQuery,
    records: &mut Vec<socketRecord>,
    limit: usize,
) -> io::Result<dumpProgress> {
    decodeFrames(
        data,
        &dumpIdentity {
            sequence: query.sequence,
            port: query.port,
            deadline: query.deadline,
        },
        records,
        limit,
        |message| match message {
            SockDiagMessage::InetResponse(response) => translate(*response, query),
            _ => Err(invalid("Unexpected socket dump payload")),
        },
    )
}
pub(crate) fn listSockets(
    family: addressFamily,
    protocol: socketProtocol,
    deadline: Instant,
    limit: usize,
) -> io::Result<socketSnapshot> {
    let (records, truncated) = querySocketRows(
        family,
        protocol,
        ExtensionFlags::empty(),
        deadline,
        limit,
        decodeDatagram,
    )?;
    Ok(socketSnapshot {
        provider: "linuxInetDiag",
        family,
        protocol,
        records,
        truncated,
    })
}
type socketDecoder<record> =
    fn(&[u8], &dumpQuery, &mut Vec<record>, usize) -> io::Result<dumpProgress>;
fn querySocketRows<record>(
    family: addressFamily,
    protocol: socketProtocol,
    extensions: ExtensionFlags,
    deadline: Instant,
    limit: usize,
    decode: socketDecoder<record>,
) -> io::Result<(Vec<record>, bool)> {
    remaining(deadline)?;
    let mut socket = Socket::new(NETLINK_SOCK_DIAG)?;
    let port = socket.bind_auto()?.port_number();
    socket.connect(&SocketAddr::new(0, 0))?;
    socket.set_non_blocking(true)?;
    let query = dumpQuery {
        family: if family == addressFamily::ipv4 {
            AF_INET
        } else {
            AF_INET6
        },
        protocol,
        sequence: nextSequence.fetch_add(1, Ordering::Relaxed),
        port,
        deadline,
    };
    let request = InetRequest {
        family: query.family,
        protocol: if protocol == socketProtocol::tcp {
            IPPROTO_TCP
        } else {
            IPPROTO_UDP
        },
        extensions,
        states: StateFlags::from_bits_retain(u32::MAX),
        socket_id: if family == addressFamily::ipv4 {
            SocketId::new_v4()
        } else {
            SocketId::new_v6()
        },
    };
    let mut header = NetlinkHeader::default();
    header.flags = NLM_F_REQUEST | NLM_F_DUMP | NLM_F_ACK;
    header.sequence_number = query.sequence;
    header.port_number = port;
    let mut packet = NetlinkMessage::new(
        header,
        NetlinkPayload::InnerMessage(SockDiagMessage::InetRequest(request)),
    );
    packet.finalize();
    let mut bytes = vec![0; packet.buffer_len()];
    packet.serialize(&mut bytes);
    remaining(deadline)?;
    if socket.send(&bytes, 0)? != bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "Incomplete native socket query",
        ));
    }
    let mut records = Vec::new();
    let mut receivedBytes = 0usize;
    loop {
        let data = receive(&socket, deadline)?;
        receivedBytes += data.len();
        if receivedBytes > 16 * 1024 * 1024 {
            return Err(invalid("Socket dump exceeds aggregate byte limit"));
        }
        let progress = decode(&data, &query, &mut records, limit)?;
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
    use netlink_packet_core::{DoneMessage, ErrorMessage, NLM_F_DUMP_INTR, NLM_F_MULTIPART};
    use netlink_packet_sock_diag::inet::InetResponseHeader;
    use std::time::Duration;
    fn query() -> dumpQuery {
        dumpQuery {
            family: AF_INET,
            protocol: socketProtocol::tcp,
            sequence: 7,
            port: 11,
            deadline: Instant::now() + Duration::from_secs(3),
        }
    }
    fn row() -> InetResponse {
        let mut id = SocketId::new_v4();
        id.source_address = "127.0.0.1".parse().unwrap();
        id.source_port = 1234;
        id.cookie = [0x01020304u32.to_ne_bytes(), 0x05060708u32.to_ne_bytes()]
            .concat()
            .try_into()
            .unwrap();
        InetResponse {
            header: InetResponseHeader {
                family: AF_INET,
                state: TCP_LISTEN,
                timer: None,
                socket_id: id,
                recv_queue: 0,
                send_queue: 0,
                uid: 1000,
                inode: 99,
            },
            nlas: Default::default(),
        }
    }
    fn frame(payload: NetlinkPayload<SockDiagMessage>, flags: u16, sequence: u32) -> Vec<u8> {
        let mut header = NetlinkHeader::default();
        header.flags = flags;
        header.sequence_number = sequence;
        header.port_number = 11;
        let mut packet = NetlinkMessage::new(header, payload);
        packet.finalize();
        let mut bytes = vec![0; packet.buffer_len()];
        packet.serialize(&mut bytes);
        bytes
    }
    fn done(code: i32, flags: u16) -> Vec<u8> {
        let mut result = DoneMessage::default();
        result.code = code;
        frame(NetlinkPayload::Done(result), flags, 7)
    }
    #[test]
    fn dumpErrorsNeverBecomeEmptySuccess() {
        for code in [-libc::EPERM, -libc::EACCES, i32::MIN, 1] {
            let mut error = ErrorMessage::default();
            error.code = std::num::NonZeroI32::new(code);
            let data = frame(NetlinkPayload::Error(error), 0, 7);
            let result = decodeDatagram(&data, &query(), &mut vec![], 10).unwrap_err();
            if code == -libc::EPERM || code == -libc::EACCES {
                assert_eq!(result.raw_os_error(), Some(-code));
            } else {
                assert_eq!(result.kind(), io::ErrorKind::InvalidData);
            }
        }
        assert_eq!(
            decodeDatagram(&done(-libc::ENOBUFS, 0), &query(), &mut vec![], 10)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOBUFS)
        );
        assert_eq!(
            decodeDatagram(&done(0, NLM_F_DUMP_INTR), &query(), &mut vec![], 10)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
        assert!(
            decodeDatagram(
                &frame(NetlinkPayload::Overrun(vec![]), 0, 7),
                &query(),
                &mut vec![],
                10
            )
            .is_err()
        );
        assert_eq!(
            decodeDatagram(
                &frame(NetlinkPayload::Error(ErrorMessage::default()), 0, 7),
                &query(),
                &mut vec![],
                10
            )
            .unwrap(),
            dumpProgress::more
        );
        assert_eq!(
            decodeDatagram(&done(0, 0), &query(), &mut vec![], 10).unwrap(),
            dumpProgress::finished
        );
    }
    #[test]
    fn framingIdentityAndLimits() {
        let data = frame(
            NetlinkPayload::InnerMessage(SockDiagMessage::InetResponse(Box::new(row()))),
            NLM_F_MULTIPART,
            7,
        );
        let mut records = vec![];
        assert_eq!(
            decodeDatagram(
                &[data.clone(), done(0, 0)].concat(),
                &query(),
                &mut records,
                1
            )
            .unwrap(),
            dumpProgress::finished
        );
        assert_eq!(records[0].tcpState, Some(tcpState::listening));
        assert_eq!(records[0].remoteEndpoint, None);
        assert_eq!(records[0].nativeCookie, Some(0x0506070801020304));
        assert_eq!(
            decodeDatagram(
                &[data.clone(), data.clone(), done(0, 0)].concat(),
                &query(),
                &mut vec![],
                1
            )
            .unwrap(),
            dumpProgress::limited
        );
        assert!(
            decodeDatagram(
                &[done(0, 0), data.clone()].concat(),
                &query(),
                &mut vec![],
                10
            )
            .is_err()
        );
        assert!(
            decodeDatagram(
                &[done(0, 0), done(0, 0)].concat(),
                &query(),
                &mut vec![],
                10
            )
            .is_err()
        );
        for invalid in [vec![], vec![1, 2, 3], frame(NetlinkPayload::Noop, 0, 8)] {
            assert!(decodeDatagram(&invalid, &query(), &mut vec![], 10).is_err());
        }
        let mut invalid = data;
        invalid[..4].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert!(decodeDatagram(&invalid, &query(), &mut vec![], 10).is_err());
        let mut expired = query();
        expired.deadline = Instant::now() - Duration::from_secs(1);
        assert_eq!(
            decodeDatagram(&done(0, 0), &expired, &mut vec![], 10)
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
    }
    #[cfg(feature = "tcpConnections")]
    #[test]
    fn tcpInfoAttributesPreserveMissingAndRejectAmbiguity() {
        use netlink_packet_core::DefaultNla;
        use netlink_packet_sock_diag::inet::nlas::Nla;
        assert!(translateInfo(row(), &query()).unwrap().info.is_none());
        let mut bytes = vec![0; 512];
        bytes[68..72].copy_from_slice(&123u32.to_ne_bytes());
        bytes[200..208].copy_from_slice(&456u64.to_ne_bytes());
        let attribute = Nla::Other(DefaultNla::new(INET_DIAG_INFO, bytes));
        let mut response = row();
        response.nlas.push(attribute.clone());
        let wire = frame(
            NetlinkPayload::InnerMessage(SockDiagMessage::InetResponse(Box::new(response.clone()))),
            NLM_F_MULTIPART,
            7,
        );
        let mut records = Vec::new();
        assert_eq!(
            decodeInfoDatagram(&[wire, done(0, 0)].concat(), &query(), &mut records, 1).unwrap(),
            dumpProgress::finished
        );
        let info = records[0].info.as_ref().unwrap();
        assert_eq!(info.roundTrip, Duration::from_micros(123));
        assert_eq!(info.sentBytes.unwrap().value, 456);
        response.nlas.push(attribute);
        assert!(translateInfo(response, &query()).is_err());
        for length in [71, 4097] {
            let mut response = row();
            response
                .nlas
                .push(Nla::Other(DefaultNla::new(INET_DIAG_INFO, vec![0; length])));
            assert!(translateInfo(response, &query()).is_err());
        }
    }
    #[test]
    fn nativeReadWaitHonorsDeadline() {
        let mut socket = Socket::new(NETLINK_SOCK_DIAG).unwrap();
        socket.bind_auto().unwrap();
        socket.set_non_blocking(true).unwrap();
        let start = Instant::now();
        let error = waitReadable(&socket, start + Duration::from_millis(20)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(2));
    }
    #[test]
    fn udpPeersAndUnknownMetadata() {
        let mut response = row();
        response.header.state = TCP_ESTABLISHED;
        response.header.inode = 0;
        response.header.uid = 0;
        response.header.socket_id.cookie = [255; 8];
        response.header.socket_id.destination_address = "192.0.2.53".parse().unwrap();
        response.header.socket_id.destination_port = 53;
        let mut udp = query();
        udp.protocol = socketProtocol::udp;
        let record = translate(response.clone(), &udp).unwrap();
        assert_eq!(record.tcpState, None);
        assert_eq!(record.remoteEndpoint.unwrap().port, 53);
        assert_eq!(
            (record.nativeCookie, record.nativeInode, record.nativeUid),
            (None, None, None)
        );
        response.header.uid = 1000;
        assert_eq!(
            translate(response.clone(), &udp).unwrap().nativeUid,
            Some(1000)
        );
        response.header.family = AF_INET6;
        response.header.socket_id = SocketId::new_v6();
        response.header.socket_id.interface_id = 7;
        assert!(translate(response.clone(), &udp).is_err());
        udp.family = AF_INET6;
        let record = translate(response, &udp).unwrap();
        assert_eq!(record.interfaceIndex, Some(7));
        assert_eq!(record.localEndpoint.scopeId, None);
        assert_eq!(state(255), tcpState::unknown);
    }
}

#[cfg(feature = "tcpConnections")]
fn translateInfo(
    response: InetResponse,
    query: &dumpQuery,
) -> io::Result<crate::system::tcp::tcpConnectionRecord> {
    use netlink_packet_core::Nla;
    let mut info = None;
    for attribute in &response.nlas {
        if attribute.kind() != INET_DIAG_INFO {
            continue;
        }
        if info.is_some() {
            return Err(invalid("Duplicate native TCP info attribute"));
        }
        let length = attribute.value_len();
        if length > 4096 {
            return Err(invalid("Native TCP info attribute exceeds bound"));
        }
        let mut bytes = vec![0; length];
        attribute.emit_value(&mut bytes);
        info = Some(super::tcp::decode(&bytes)?);
    }
    Ok(crate::system::tcp::tcpConnectionRecord {
        socket: translate(response, query)?,
        info,
    })
}
#[cfg(feature = "tcpConnections")]
fn decodeInfoDatagram(
    data: &[u8],
    query: &dumpQuery,
    records: &mut Vec<crate::system::tcp::tcpConnectionRecord>,
    limit: usize,
) -> io::Result<dumpProgress> {
    decodeFrames(
        data,
        &dumpIdentity {
            sequence: query.sequence,
            port: query.port,
            deadline: query.deadline,
        },
        records,
        limit,
        |message| match message {
            SockDiagMessage::InetResponse(response) => translateInfo(*response, query),
            _ => Err(invalid("Unexpected TCP connection dump payload")),
        },
    )
}
#[cfg(feature = "tcpConnections")]
pub(crate) fn listTcpConnections(
    family: addressFamily,
    deadline: Instant,
    limit: usize,
) -> io::Result<crate::system::tcp::tcpConnectionSnapshot> {
    let (records, truncated) = querySocketRows(
        family,
        socketProtocol::tcp,
        ExtensionFlags::INFO,
        deadline,
        limit,
        decodeInfoDatagram,
    )?;
    Ok(crate::system::tcp::tcpConnectionSnapshot {
        provider: "linuxInetDiagTcpInfo",
        family,
        records,
        truncated,
    })
}
