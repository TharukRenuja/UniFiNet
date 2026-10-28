//! Explicit active checks. Importing this module sends no traffic.
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    io,
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};

/// A single connection attempt, including failure timing and the original I/O error.
/// A successful handshake does not establish application health or internet access.
#[derive(Debug)]
pub struct tcpProbe {
    pub target: SocketAddr,
    pub elapsed: Duration,
    /// On success, the local endpoint chosen for this connection.
    pub connection: io::Result<SocketAddr>,
}

/// Attempts one TCP handshake with a numeric endpoint, then drops the connection.
/// No DNS lookup, retries, application data or background task is started.
/// Invalid deadlines fail before connecting; connection failures stay in the report.
/// Blocking native scheduling can make elapsed time exceed the requested timeout.
pub fn probeTcp(target: SocketAddr, timeout: Duration) -> io::Result<tcpProbe> {
    let started = Instant::now();
    if timeout.is_zero() || started.checked_add(timeout).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Probe timeout must be nonzero and representable",
        ));
    }
    let connection =
        TcpStream::connect_timeout(&target, timeout).and_then(|stream| stream.local_addr());
    Ok(tcpProbe {
        target,
        elapsed: started.elapsed(),
        connection,
    })
}

/// Async counterpart to probeTcp on the caller's Tokio runtime (I/O and time enabled).
/// Dropping the future releases its owned connection attempt; it cannot undo emitted packets.
/// No background task, target lookup or application data. Timeout is cooperative and
/// late completion is rejected; runtime stalls can still delay return. Timing starts on poll.
#[cfg(feature = "diagnosticsAsync")]
pub async fn probeTcpAsync(target: SocketAddr, timeout: Duration) -> io::Result<tcpProbe> {
    let started = Instant::now();
    if timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Probe timeout must be nonzero",
        ));
    }
    let deadline = started.checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Probe deadline is not representable",
        )
    })?;
    let expired = || io::Error::new(io::ErrorKind::TimedOut, "TCP probe deadline expired");
    let connection = if Instant::now() >= deadline {
        Err(expired())
    } else {
        match tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), async {
            tokio::net::TcpStream::connect(target).await?.local_addr()
        })
        .await
        {
            _ if Instant::now() >= deadline => Err(expired()),
            Ok(result) => result,
            Err(_) => Err(expired()),
        }
    };
    Ok(tcpProbe {
        target,
        elapsed: started.elapsed(),
        connection,
    })
}

#[cfg(feature = "icmp")]
pub mod icmp;

/// Probes1..=256 caller-supplied numeric endpoints sequentially, preserving order/duplicates.
/// Timeout applies separately to each attempt, not to the whole list; callers may wrap the
/// returned future in an overall deadline. Each native failure remains in its own report.
/// Cancelling drops the current attempt and starts no later targets. Already emitted traffic
/// cannot be undone. No range expansion, DNS, retry, task or application payload is supplied.
#[cfg(feature = "diagnosticsAsync")]
pub async fn probeTcpTargetsAsync(
    targets: &[SocketAddr],
    timeout: Duration,
) -> io::Result<Vec<tcpProbe>> {
    validateTargets(targets, timeout)?;
    let mut reports = Vec::with_capacity(targets.len());
    for target in targets {
        reports.push(probeTcpAsync(*target, timeout).await?);
    }
    Ok(reports)
}

pub mod discovery;

#[cfg(feature = "windowsPacket")]
pub mod driver;

/// Blocking counterpart to probeTcpTargetsAsync, available without an async runtime.
/// Probes1..=256 numeric endpoints sequentially and preserves order, duplicates and native
/// connection failures. Timeout is PER ATTEMPT, not a whole-batch deadline; blocking calls
/// can finish late. No cancellation, DNS, range expansion, retries or application data.
pub fn probeTcpTargets(targets: &[SocketAddr], timeout: Duration) -> io::Result<Vec<tcpProbe>> {
    validateTargets(targets, timeout)?;
    targets
        .iter()
        .map(|target| probeTcp(*target, timeout))
        .collect()
}
/// Blocking numeric batch with a caller-owned whole-operation deadline and per-attempt cap.
/// Validates inputs before traffic; an expired deadline returns an empty partial report.
/// Each attempt gets min(timeout, remaining budget); stops before the next target when expiry
/// is observed. Scheduling can delay dispatch after that check; this is not a hard deadline.
/// Native calls may return late: retain that attempt's actual result and mark deadlineReached.
/// Order/duplicates are preserved. No retries, DNS, expansion, payload or hard cancellation.
pub fn probeTcpTargetsUntil(
    targets: &[SocketAddr],
    timeout: Duration,
    deadline: Instant,
) -> io::Result<discovery::tcpDiscovery> {
    validateTargets(targets, timeout)?;
    let mut reports = Vec::with_capacity(targets.len());
    for target in targets {
        let Some(remaining) = deadline
            .checked_duration_since(Instant::now())
            .filter(|value| !value.is_zero())
        else {
            break;
        };
        reports.push(probeTcp(*target, timeout.min(remaining))?);
    }
    Ok(discovery::tcpDiscovery {
        reports,
        plannedTargets: targets.len(),
        deadlineReached: Instant::now() >= deadline,
    })
}
/// Async batch with a shared deadline, retaining completed attempt evidence.
/// An attempt interrupted by the batch deadline is omitted; plannedTargets exposes incompleteness.
/// Cancellation drops the active connection attempt; already emitted packets cannot be undone.
/// Deadline checks are cooperative and runtime stalls can delay completion.
#[cfg(feature = "diagnosticsAsync")]
pub async fn probeTcpTargetsUntilAsync(
    targets: &[SocketAddr],
    timeout: Duration,
    deadline: Instant,
) -> io::Result<discovery::tcpDiscovery> {
    validateTargets(targets, timeout)?;
    let mut reports = Vec::with_capacity(targets.len());
    for target in targets {
        if Instant::now() >= deadline {
            break;
        }
        let attempt = tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            probeTcpAsync(*target, timeout),
        )
        .await;
        match attempt {
            Ok(report) => reports.push(report?),
            Err(_) => break,
        }
    }
    Ok(discovery::tcpDiscovery {
        reports,
        plannedTargets: targets.len(),
        deadlineReached: Instant::now() >= deadline,
    })
}
fn validateTargets(targets: &[SocketAddr], timeout: Duration) -> io::Result<()> {
    if !(1..=256).contains(&targets.len())
        || timeout.is_zero()
        || Instant::now().checked_add(timeout).is_none()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP probes require1..=256 targets and a positive representable per-target timeout",
        ));
    }
    Ok(())
}
