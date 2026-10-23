//! Bounded native netlink framing and datagram transport shared by inspection readers.
#![allow(non_snake_case, non_camel_case_types)]
use crate::system::timeout::remaining;
#[cfg(any(
    feature = "socketInfo",
    feature = "neighborInfo",
    feature = "routeInfo",
    feature = "counterInfo",
    feature = "queueInfo",
    feature = "linkInfo",
    feature = "addressControl"
))]
use netlink_packet_core::{
    NLM_F_DUMP_INTR, NLM_F_MULTIPART, NetlinkBuffer, NetlinkDeserializable, NetlinkMessage,
    NetlinkPayload,
};
use netlink_sys::Socket;
use std::{io, os::fd::AsRawFd, time::Instant};
#[cfg(any(
    feature = "socketInfo",
    feature = "neighborInfo",
    feature = "routeInfo",
    feature = "counterInfo",
    feature = "queueInfo",
    feature = "linkInfo",
    feature = "addressControl"
))]
pub(super) struct dumpIdentity {
    pub sequence: u32,
    pub port: u32,
    pub deadline: Instant,
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
#[cfg(any(
    feature = "socketInfo",
    feature = "neighborInfo",
    feature = "routeInfo",
    feature = "counterInfo",
    feature = "queueInfo",
    feature = "linkInfo",
    feature = "addressControl"
))]
#[derive(Debug, PartialEq, Eq)]
pub(super) enum dumpProgress {
    more,
    finished,
    limited,
}
#[cfg(any(
    feature = "socketInfo",
    feature = "neighborInfo",
    feature = "routeInfo",
    feature = "counterInfo",
    feature = "queueInfo",
    feature = "linkInfo",
    feature = "addressControl"
))]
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
#[cfg(any(
    feature = "socketInfo",
    feature = "neighborInfo",
    feature = "routeInfo",
    feature = "counterInfo",
    feature = "queueInfo",
    feature = "linkInfo",
    feature = "addressControl"
))]
pub(super) fn decodeFrames<I: NetlinkDeserializable, R>(
    data: &[u8],
    query: &dumpIdentity,
    records: &mut Vec<R>,
    limit: usize,
    mut translate: impl FnMut(I) -> io::Result<R>,
) -> io::Result<dumpProgress> {
    if data.is_empty() {
        return Err(invalid("Empty netlink dump datagram"));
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
        let packet = NetlinkMessage::<I>::deserialize(&remaining[..length])
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if packet.header.sequence_number != query.sequence
            || ![0, query.port].contains(&packet.header.port_number)
        {
            return Err(invalid("Unexpected netlink reply identity"));
        }
        if packet.header.flags & NLM_F_DUMP_INTR != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Kernel netlink dump was interrupted",
            ));
        }
        match packet.payload {
            NetlinkPayload::Noop => {}
            NetlinkPayload::Error(error) => kernelResult(error.raw_code())?,
            NetlinkPayload::Done(result) => {
                kernelResult(result.code)?;
                if done {
                    return Err(invalid("Duplicate netlink dump completion"));
                }
                done = true;
            }
            NetlinkPayload::InnerMessage(response) => {
                if done || packet.header.flags & NLM_F_MULTIPART == 0 {
                    return Err(invalid("Netlink row outside multipart dump"));
                }
                let record = translate(response)?;
                if records.len() < limit {
                    records.push(record);
                } else {
                    limited = true;
                }
            }
            NetlinkPayload::Overrun(_) => {
                return Err(io::Error::other("Kernel netlink dump overrun"));
            }
            _ => return Err(invalid("Unexpected netlink dump payload")),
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
pub(super) fn waitReadable(socket: &Socket, deadline: Instant) -> io::Result<()> {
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
pub(super) fn receive(socket: &Socket, deadline: Instant) -> io::Result<Vec<u8>> {
    waitReadable(socket, deadline)?;
    let mut empty = Vec::<u8>::new();
    let (length, sender) = socket.recv_from(
        &mut empty,
        libc::MSG_PEEK | libc::MSG_TRUNC | libc::MSG_DONTWAIT,
    )?;
    if sender.port_number() != 0 || sender.multicast_groups() != 0 {
        return Err(invalid("Netlink dump reply is not a kernel unicast"));
    }
    if length == 0 || length > 1024 * 1024 {
        return Err(invalid("Netlink dump datagram exceeds resource limit"));
    }
    let mut data = Vec::<u8>::with_capacity(length);
    let (received, sender) = socket.recv_from(&mut data, libc::MSG_TRUNC | libc::MSG_DONTWAIT)?;
    if received != length
        || data.len() != received
        || sender.port_number() != 0
        || sender.multicast_groups() != 0
    {
        return Err(invalid("Truncated or inconsistent netlink dump datagram"));
    }
    Ok(data)
}
