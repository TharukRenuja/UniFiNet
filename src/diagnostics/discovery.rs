//! Explicit bounded TCP range checks, without application data or service identification.
use super::tcpProbe;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};

/// Probe results and whole-operation completion evidence. Ordering follows the originating API.
#[derive(Debug)]
pub struct tcpDiscovery {
    pub reports: Vec<tcpProbe>,
    pub plannedTargets: usize,
    /// True when the whole-operation deadline was reached, including during the last attempt.
    pub deadlineReached: bool,
}

/// Checks an inclusive numeric range with 1..=64 nonzero ports and at most 256 total attempts.
/// The address range itself is limited to 256 addresses. All input is checked before traffic.
/// Each attempt gets the smaller of its timeout and the remaining whole-operation budget.
/// A past deadline returns an empty partial result. Native blocking calls can return late;
/// reports retain their actual connection result and no later attempt starts after expiry.
/// No IPv6 zone is inferred: link-local IPv6, unspecified, multicast and IPv4 broadcast
/// and IPv4-mapped IPv6 targets are rejected. Success establishes only a TCP handshake, never device identity.
pub fn discoverTcpRange(
    firstAddress: IpAddr,
    lastAddress: IpAddr,
    ports: &[u16],
    timeout: Duration,
    deadline: Instant,
) -> io::Result<tcpDiscovery> {
    let targets = rangeTargets(firstAddress, lastAddress, ports, timeout)?;
    super::probeTcpTargetsUntil(&targets, timeout, deadline)
}

/// Async numeric range discovery with the same validation and ordering as discoverTcpRange.
/// Retains completed attempts at the shared deadline; an interrupted attempt is omitted.
/// Dropping the future discards collected results and cannot undo emitted traffic.
#[cfg(feature = "diagnosticsAsync")]
pub async fn discoverTcpRangeAsync(
    firstAddress: IpAddr,
    lastAddress: IpAddr,
    ports: &[u16],
    timeout: Duration,
    deadline: Instant,
) -> io::Result<tcpDiscovery> {
    let targets = rangeTargets(firstAddress, lastAddress, ports, timeout)?;
    super::probeTcpTargetsUntilAsync(&targets, timeout, deadline).await
}

fn rangeTargets(
    firstAddress: IpAddr,
    lastAddress: IpAddr,
    ports: &[u16],
    timeout: Duration,
) -> io::Result<Vec<SocketAddr>> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid or excessive TCP discovery range, ports or timeout",
        )
    };
    if ports.is_empty()
        || ports.len() > 64
        || ports.contains(&0)
        || timeout.is_zero()
        || Instant::now().checked_add(timeout).is_none()
    {
        return Err(invalid());
    }
    let (first, last, ipv6) = match (firstAddress, lastAddress) {
        (IpAddr::V4(first), IpAddr::V4(last)) => {
            (u32::from(first) as u128, u32::from(last) as u128, false)
        }
        (IpAddr::V6(first), IpAddr::V6(last)) => (u128::from(first), u128::from(last), true),
        _ => return Err(invalid()),
    };
    let count = last
        .checked_sub(first)
        .and_then(|difference| difference.checked_add(1))
        .filter(|count| *count <= 256)
        .ok_or_else(invalid)? as usize;
    let plannedTargets = count
        .checked_mul(ports.len())
        .filter(|count| *count <= 256)
        .ok_or_else(invalid)?;
    let addressAt = |offset: usize| {
        if ipv6 {
            IpAddr::V6(Ipv6Addr::from(first + offset as u128))
        } else {
            IpAddr::V4(Ipv4Addr::from((first + offset as u128) as u32))
        }
    };
    for offset in 0..count {
        let address = addressAt(offset);
        if address.is_unspecified()
            || address.is_multicast()
            || match address {
                IpAddr::V4(address) => address.is_broadcast(),
                IpAddr::V6(address) => {
                    address.is_unicast_link_local() || address.to_ipv4_mapped().is_some()
                }
            }
        {
            return Err(invalid());
        }
    }
    let mut targets = Vec::with_capacity(plannedTargets);
    for offset in 0..count {
        for port in ports {
            targets.push(SocketAddr::new(addressAt(offset), *port));
        }
    }
    Ok(targets)
}
