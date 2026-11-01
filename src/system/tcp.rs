//! Read-only measurements on a caller-retained connected TCP stream, not process-wide traffic.
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    io,
    net::TcpStream,
    time::{Duration, Instant},
};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum tcpInfoBasis {
    linuxTcpInfo,
    windowsTcpInfoV0,
    macosTcpConnectionInfo,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct tcpByteCounter {
    pub value: u64,
    /// Native width is retained even when its value is widened to u64.
    pub bitWidth: u8,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct tcpStreamInfo {
    pub basis: tcpInfoBasis,
    pub nativeState: u32,
    /// Native estimated/smoothed RTT. Zero is a native value, not a measured-zero guarantee.
    pub roundTrip: Duration,
    /// Native byte counters with provider-specific semantics; not billing or payload totals.
    pub sentBytes: Option<tcpByteCounter>,
    pub receivedBytes: Option<tcpByteCounter>,
    pub retransmittedBytes: Option<tcpByteCounter>,
}
/// Reads native connection statistics without sending data or enabling collection.
/// The borrowed stream is retained through the query; other threads/remote peers may change
/// its state. This is not a historical snapshot, exclusive owner or process/socket-table join.
/// Positive deadline is cooperative: synchronous native calls may finish late; late results fail.
pub fn getTcpInfo(stream: &TcpStream, timeout: Duration) -> io::Result<tcpStreamInfo> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "TCP info deadline must be positive and representable",
            )
        })?;
    super::timeout::remaining(deadline)?;
    stream.peer_addr()?;
    #[cfg(target_os = "linux")]
    let result = crate::platform::linux::tcp::read(stream);
    #[cfg(target_os = "windows")]
    let result = crate::platform::windows::tcp::read(stream);
    #[cfg(target_os = "macos")]
    let result = crate::platform::macos::tcp::read(stream);
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    let result = Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP connection info backend unavailable",
    ));
    super::timeout::remaining(deadline)?;
    result
}

/// Cached route path MTU in bytes. This does not initiate path discovery or measure payload size.
/// Linux and Windows support IPv4/IPv6; macOS supports IPv6 only (native result caps at 65535).
/// The synchronous native read has a cooperative deadline and can report a stale route cache.
pub fn getSocketPathMtu(stream: &TcpStream, timeout: Duration) -> io::Result<u32> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Invalid path MTU deadline"))?;
    super::timeout::remaining(deadline)?;
    #[cfg(target_os = "linux")]
    let result = crate::platform::linux::tcp::readPathMtu(stream, stream.peer_addr()?);
    #[cfg(target_os = "windows")]
    let result = crate::platform::windows::tcp::readPathMtu(stream, stream.peer_addr()?);
    #[cfg(target_os = "macos")]
    let result = crate::platform::macos::tcp::readPathMtu(stream, stream.peer_addr()?);
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    let result = {
        let _ = stream;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Socket path MTU provider unavailable",
        ))
    };
    super::timeout::remaining(deadline)?;
    result
}

/// Reads the cached route MTU of a connected UDP socket without sending a probe or changing
/// its peer. Uses the same platform/family limits and cooperative deadline as TCP inspection.
pub fn getDatagramPathMtu(stream: &std::net::UdpSocket, timeout: Duration) -> io::Result<u32> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Invalid path MTU deadline"))?;
    super::timeout::remaining(deadline)?;
    #[cfg(target_os = "linux")]
    let result = crate::platform::linux::tcp::readPathMtu(stream, stream.peer_addr()?);
    #[cfg(target_os = "windows")]
    let result = crate::platform::windows::tcp::readPathMtu(stream, stream.peer_addr()?);
    #[cfg(target_os = "macos")]
    let result = crate::platform::macos::tcp::readPathMtu(stream, stream.peer_addr()?);
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    let result = {
        let _ = stream;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Socket path MTU provider unavailable",
        ))
    };
    super::timeout::remaining(deadline)?;
    result
}

/// A native socket-table row and its optional TCP measurements, acquired in the same dump.
#[cfg(feature = "tcpConnections")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct tcpConnectionRecord {
    pub socket: super::sockets::socketRecord,
    /// Missing native info remains absent, never fabricated as zero.
    pub info: Option<tcpStreamInfo>,
}
#[cfg(feature = "tcpConnections")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct tcpConnectionSnapshot {
    pub provider: &'static str,
    pub family: super::addressFamily,
    pub records: Vec<tcpConnectionRecord>,
    pub truncated: bool,
}
/// Requests one family of visible TCP rows with measurements where the kernel supplies them.
/// Linux current-network-namespace INET_DIAG only; no process scan, probes or configuration.
/// Socket identity/counters are observation-time evidence, not retained lifetime/ownership.
#[cfg(feature = "tcpConnections")]
pub fn listTcpConnections(
    family: super::addressFamily,
    timeout: Duration,
    maxRecords: usize,
) -> io::Result<tcpConnectionSnapshot> {
    let deadline = tcpDumpDeadline(timeout, maxRecords)?;
    super::timeout::remaining(deadline)?;
    #[cfg(target_os = "linux")]
    let result = crate::platform::linux::listTcpConnections(family, deadline, maxRecords);
    #[cfg(not(target_os = "linux"))]
    let result = {
        let _ = family;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Native TCP table measurements unavailable for this OS",
        ))
    };
    super::timeout::remaining(deadline)?;
    result
}

#[cfg(feature = "tcpConnections")]
fn tcpDumpDeadline(timeout: Duration, maxRecords: usize) -> io::Result<Instant> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "TCP dump deadline must be positive and representable",
            )
        })?;
    if !(1..=16384).contains(&maxRecords) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP dump needs1..=16384 output records",
        ));
    }
    Ok(deadline)
}

/// Associations sampled while the retained process remained live at both checkpoints.
/// Descriptors are not retained; shared/passed sockets and ABA changes prevent exclusivity.
#[cfg(feature = "processTcpInfo")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct processTcpConnectionSnapshot {
    pub identity: super::processes::processIdentity,
    pub snapshot: tcpConnectionSnapshot,
}
/// Linux-only descriptor/inode association of measured TCP rows, with before/after checks.
/// Native visibility, partial scans and current caller network namespace remain explicit.
/// The result is not a per-process byte delta or proof that this process caused every byte.
#[cfg(feature = "processTcpInfo")]
pub fn listProcessTcpConnections(
    process: &super::processes::processHandle,
    family: super::addressFamily,
    timeout: Duration,
    maxRecords: usize,
) -> io::Result<processTcpConnectionSnapshot> {
    let deadline = tcpDumpDeadline(timeout, maxRecords)?;
    super::timeout::remaining(deadline)?;
    #[cfg(target_os = "linux")]
    {
        if !process.isRunning()? {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Process has exited",
            ));
        }
        let snapshot = crate::platform::linux::listProcessTcpConnections(
            process.identity().processId,
            family,
            deadline,
            maxRecords,
        )?;
        if !process.isRunning()? {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Process exited during TCP measurement query",
            ));
        }
        super::timeout::remaining(deadline)?;
        Ok(processTcpConnectionSnapshot {
            identity: process.identity().clone(),
            snapshot,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (process, family);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Process-associated TCP table measurements unavailable for this OS",
        ))
    }
}
