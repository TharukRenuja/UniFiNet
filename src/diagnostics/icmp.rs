//! One explicit numeric ICMP probe, using an established native socket/codec implementation.
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    io,
    net::IpAddr,
    time::{Duration, Instant},
};
use surge_ping::{Client, Config, ICMP, IcmpPacket, PingIdentifier, PingSequence, SurgeError};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct icmpResponse {
    pub source: IpAddr,
    pub icmpType: u8,
    pub icmpCode: u8,
    /// Only an echo reply with code zero; an ICMP error response is not probe success.
    pub echoReply: bool,
    /// Native async receive timing, not precise wire latency.
    pub roundTrip: Duration,
}
#[derive(Debug)]
pub struct icmpProbe {
    pub target: IpAddr,
    pub elapsed: Duration,
    pub response: io::Result<icmpResponse>,
}
fn translate(packet: IcmpPacket, roundTrip: Duration) -> icmpResponse {
    let (source, icmpType, icmpCode, expectedType) = match packet {
        IcmpPacket::V4(packet) => (
            IpAddr::V4(packet.get_source()),
            packet.get_icmp_type().0,
            packet.get_icmp_code().0,
            0,
        ),
        IcmpPacket::V6(packet) => (
            IpAddr::V6(packet.get_source()),
            packet.get_icmpv6_type().0,
            packet.get_icmpv6_code().0,
            129,
        ),
    };
    icmpResponse {
        source,
        icmpType,
        icmpCode,
        echoReply: icmpType == expectedType && icmpCode == 0,
        roundTrip,
    }
}
fn nativeError(error: SurgeError) -> io::Error {
    match error {
        SurgeError::IOError(error) => error,
        error @ SurgeError::Timeout { .. } => io::Error::new(io::ErrorKind::TimedOut, error),
        error => io::Error::other(error),
    }
}
/// Emits one echo request with a fixed32byte zero payload; no DNS, retries or elevation.
/// Requires the caller's Tokio I/O/timer runtime. Native DGRAM sockets may fall back to RAW
/// under existing privileges. A native receive task is started explicitly and aborted when
/// this owned client drops; abort completion is scheduled, not synchronously joined.
/// Deadline is cooperative from first poll; cancellation cannot undo an emitted request.
/// Unscoped IPv6 link-local, mapped IPv6, multicast, IPv4 limited-broadcast and unspecified targets are rejected.
/// A response can be an ICMP error. Replies are correlation evidence, not authenticated health.
pub async fn probeIcmp(target: IpAddr, timeout: Duration) -> io::Result<icmpProbe> {
    probeIcmpSized(target, timeout, 32).await
}
/// One echo request with0..=65507 zero-filled payload bytes. Payload excludes ICMP/IP headers.
/// Same target, deadline, permission and cleanup rules as probeIcmp. No user data is sent.
/// This does not set DF/hop limits, disable fragmentation or discover path MTU. Native limits,
/// IP options/headers and routing can reject smaller sizes; success does not prove no fragments.
/// Allocation is bounded and occurs only after validation, inside the caller-polled future.
pub async fn probeIcmpSized(
    target: IpAddr,
    timeout: Duration,
    payloadBytes: usize,
) -> io::Result<icmpProbe> {
    if payloadBytes > 65507 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ICMP payload exceeds65507 bytes",
        ));
    }
    let started = Instant::now();
    let invalidTarget = target.is_unspecified()
        || target.is_multicast()
        || matches!(target, IpAddr::V4(value) if value.is_broadcast())
        || matches!(target, IpAddr::V6(value) if value.is_unicast_link_local() || value.to_ipv4_mapped().is_some());
    let deadline = started
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "ICMP deadline must be positive and representable",
            )
        })?;
    if invalidTarget {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ICMP probe needs an explicit unicast target without an IPv6 link-local scope",
        ));
    }
    let expired = || io::Error::new(io::ErrorKind::TimedOut, "ICMP probe deadline expired");
    let response = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), async {
        let payload = vec![0; payloadBytes];
        let config = Config::builder()
            .kind(if target.is_ipv4() { ICMP::V4 } else { ICMP::V6 })
            .build();
        let client = Client::new(&config)?;
        let mut pinger = client.pinger(target, PingIdentifier(rand::random())).await;
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|value| !value.is_zero())
            .ok_or_else(expired)?;
        pinger.timeout(remaining);
        let (packet, roundTrip) = pinger
            .ping(PingSequence(0), &payload)
            .await
            .map_err(nativeError)?;
        Ok(translate(packet, roundTrip))
    })
    .await;
    let response = if Instant::now() >= deadline {
        Err(expired())
    } else {
        response.unwrap_or_else(|_| Err(expired()))
    };
    Ok(icmpProbe {
        target,
        elapsed: started.elapsed(),
        response,
    })
}

#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn echoAndErrorPacketsRemainDistinct() {
        use surge_ping::Icmpv6Packet;
        let source = std::net::Ipv6Addr::LOCALHOST;
        for code in [0, 1] {
            let packet = Icmpv6Packet::decode(&[129, code, 0, 0, 0, 1, 0, 0], source).unwrap();
            assert_eq!(
                translate(IcmpPacket::V6(packet), Duration::ZERO).echoReply,
                code == 0
            );
        }
        // Destination-unreachable quoting a minimal IPv6 echo request.
        let mut bytes = [0u8; 56];
        bytes[0] = 1;
        bytes[8] = 0x60;
        bytes[13] = 8;
        bytes[14] = 58;
        bytes[31] = 1;
        bytes[47] = 1;
        bytes[48] = 128;
        bytes[53] = 1;
        let packet = Icmpv6Packet::decode(&bytes, source).unwrap();
        let response = translate(IcmpPacket::V6(packet), Duration::ZERO);
        assert!(!response.echoReply);
        assert_eq!(response.icmpType, 1);
    }
}
