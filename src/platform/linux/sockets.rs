//! NETLINK_SOCK_DIAG snapshot with explicit dump integrity and resource bounds.
#![allow(non_snake_case, non_camel_case_types)]
use crate::system::sockets::{
    addressFamily, socketEndpoint, socketProtocol, socketRecord, socketSnapshot, tcpState,
};
use netlink_packet_core::{
    NLM_F_ACK, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_MULTIPART, NLM_F_REQUEST, NetlinkBuffer,
    NetlinkHeader, NetlinkMessage, NetlinkPayload,
};
use netlink_packet_sock_diag::{
    SockDiagMessage,
    constants::*,
    inet::{ExtensionFlags, InetRequest, InetResponse, SocketId, StateFlags},
};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_SOCK_DIAG};
use std::{
    io,
    os::fd::AsRawFd,
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, Instant},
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
#[derive(Debug, PartialEq, Eq)]
enum dumpProgress {
    more,
    finished,
    limited,
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|value| !value.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "Socket query deadline expired"))
}
fn kernelResult(code: i32) -> io::Result<()> {
    if code == 0 {
        return Ok(());
    }
    let errno = code
        .checked_neg()
        .filter(|value| *value > 0)
        .ok_or_else(|| invalid("Invalid native netlink result code"))?;
    Err(io::Error::from_raw_os_error(errno))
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
    if data.is_empty() {
        return Err(invalid("Empty socket dump datagram"));
    }
    let mut offset = 0;
    let mut done = false;
    let mut limited = false;
    while offset < data.len() {
        remaining(query.deadline)?;
        let remaining = &data[offset..];
        let buffer = NetlinkBuffer::new_checked(remaining)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let length = buffer.length() as usize;
        let packet = NetlinkMessage::<SockDiagMessage>::deserialize(&remaining[..length])
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if packet.header.sequence_number != query.sequence
            || ![0, query.port].contains(&packet.header.port_number)
        {
            return Err(invalid("Unexpected netlink reply identity"));
        }
        if packet.header.flags & NLM_F_DUMP_INTR != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Kernel socket dump was interrupted",
            ));
        }
        match packet.payload {
            NetlinkPayload::Noop => {}
            NetlinkPayload::Error(error) => kernelResult(error.raw_code())?,
            NetlinkPayload::Done(result) => {
                kernelResult(result.code)?;
                if done {
                    return Err(invalid("Duplicate socket dump completion"));
                }
                done = true;
            }
            NetlinkPayload::InnerMessage(SockDiagMessage::InetResponse(response)) => {
                if done || packet.header.flags & NLM_F_MULTIPART == 0 {
                    return Err(invalid("Socket row outside multipart dump"));
                }
                let record = translate(*response, query)?;
                if records.len() < limit {
                    records.push(record);
                } else {
                    limited = true;
                }
            }
            NetlinkPayload::Overrun(_) => {
                return Err(io::Error::other("Kernel socket dump overrun"));
            }
            _ => return Err(invalid("Unexpected socket dump payload")),
        }
        let aligned = (length + 3) & !3;
        if aligned > remaining.len() && length != remaining.len() {
            return Err(invalid("Truncated netlink message padding"));
        }
        offset += aligned.min(remaining.len());
    }
    Ok(if limited {
        dumpProgress::limited
    } else if done {
        dumpProgress::finished
    } else {
        dumpProgress::more
    })
}
fn waitReadable(socket: &Socket, deadline: Instant) -> io::Result<()> {
    loop {
        let remaining = remaining(deadline)?;
        let millis = remaining
            .as_millis()
            .saturating_add(1)
            .min(i32::MAX as u128) as i32;
        let mut descriptor = libc::pollfd {
            fd: socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut descriptor, 1, millis) };
        if result > 0 {
            return Ok(());
        }
        if result == 0 {
            continue;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}
fn receive(socket: &Socket, deadline: Instant) -> io::Result<Vec<u8>> {
    waitReadable(socket, deadline)?;
    let mut empty = Vec::<u8>::new();
    let (length, sender) = socket.recv_from(
        &mut empty,
        libc::MSG_PEEK | libc::MSG_TRUNC | libc::MSG_DONTWAIT,
    )?;
    if sender.port_number() != 0 || sender.multicast_groups() != 0 {
        return Err(invalid("Socket dump reply is not a kernel unicast"));
    }
    if length == 0 || length > 1024 * 1024 {
        return Err(invalid("Socket dump datagram exceeds resource limit"));
    }
    let mut data = Vec::<u8>::with_capacity(length);
    let (received, sender) = socket.recv_from(&mut data, libc::MSG_TRUNC | libc::MSG_DONTWAIT)?;
    if received != length
        || data.len() != received
        || sender.port_number() != 0
        || sender.multicast_groups() != 0
    {
        return Err(invalid("Truncated or inconsistent socket dump datagram"));
    }
    Ok(data)
}
pub(crate) fn listSockets(
    family: addressFamily,
    protocol: socketProtocol,
    deadline: Instant,
    limit: usize,
) -> io::Result<socketSnapshot> {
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
        extensions: ExtensionFlags::empty(),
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
    let mut snapshot = socketSnapshot {
        provider: "linuxInetDiag",
        family,
        protocol,
        records: Vec::new(),
        truncated: false,
    };
    let mut receivedBytes = 0usize;
    loop {
        let data = receive(&socket, deadline)?;
        receivedBytes += data.len();
        if receivedBytes > 16 * 1024 * 1024 {
            return Err(invalid("Socket dump exceeds aggregate byte limit"));
        }
        let progress = decodeDatagram(&data, &query, &mut snapshot.records, limit)?;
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
    use netlink_packet_core::{DoneMessage, ErrorMessage};
    use netlink_packet_sock_diag::inet::InetResponseHeader;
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
