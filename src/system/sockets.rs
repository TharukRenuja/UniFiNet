//! Read-only socket-table snapshots, distinct from packet capture and traffic accounting.
#![allow(non_snake_case, non_camel_case_types)]
pub use super::addressFamily;
pub use super::socketProtocol;
use std::{
    io,
    time::{Duration, Instant},
};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum tcpState {
    unknown,
    established,
    synSent,
    synReceived,
    finWait1,
    finWait2,
    timeWait,
    closed,
    closeWait,
    lastAck,
    listening,
    closing,
    deleteTcb,
}
pub use super::socketEndpoint;
/// A reported PID is an observation-time association, not a process-instance identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum associationBasis {
    nativeTablePid,
    nativeProcessDescriptor,
    nativeDescriptorInodeMatch,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct processAssociation {
    pub processId: u32,
    pub basis: associationBasis,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct socketRecord {
    /// None means not reported/collected; association never proves lifetime or exclusive ownership.
    pub processAssociations: Option<Vec<processAssociation>>,
    pub localEndpoint: socketEndpoint,
    /// None means no peer was reported; it does not mean no UDP datagrams were exchanged.
    pub remoteEndpoint: Option<socketEndpoint>,
    pub tcpState: Option<tcpState>,
    pub nativeState: Option<u32>,
    pub interfaceIndex: Option<u32>,
    /// Native identifiers are scoped to the provider/system lifetime, not permanent identities.
    pub nativeCookie: Option<u64>,
    pub nativeInode: Option<u64>,
    /// Reported socket credential UID, not a PID or evidence of exclusive process ownership.
    pub nativeUid: Option<u32>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct socketSnapshot {
    pub provider: &'static str,
    pub family: addressFamily,
    pub protocol: socketProtocol,
    pub records: Vec<socketRecord>,
    /// True means more records were present than the requested limit; do not treat this as complete.
    pub truncated: bool,
}

/// Queries one native family/protocol table with a deadline and 1..=16384 record limit.
/// No probe, capture, process scan or settings change. Native errors are retained.
/// Snapshot rows can race with socket creation/exit; no event-history completeness is promised.
pub fn listSockets(
    family: addressFamily,
    protocol: socketProtocol,
    timeout: Duration,
    maxRecords: usize,
) -> io::Result<socketSnapshot> {
    if timeout.is_zero() || maxRecords == 0 || maxRecords > 16384 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Socket query needs a nonzero deadline and 1..=16384 record limit",
        ));
    }
    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Socket deadline is not representable",
        )
    })?;
    remaining(deadline)?;
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::listSockets(family, protocol, deadline, maxRecords)
    }
    #[cfg(target_os = "windows")]
    {
        crate::platform::windows::listSockets(family, protocol, deadline, maxRecords)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (family, protocol, deadline);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Socket inspection backend is not implemented for this OS",
        ))
    }
}

pub(crate) use super::timeout::remaining;

/// A socket descriptor visible in a process scan, not a retained descriptor or lifetime handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct socketDescriptor {
    pub descriptor: u32,
    /// Linux procfs socket inode; unavailable from macOS descriptor-list rows.
    pub nativeInode: Option<u64>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct socketDescriptors {
    pub provider: &'static str,
    pub processId: u32,
    pub records: Vec<socketDescriptor>,
    /// Output or scan limits were reached. Never interpret a truncated empty result as no sockets.
    pub truncated: bool,
}
/// Explicitly inspects one process's visible descriptors, without returning names or paths.
/// Descriptor/PID reuse can race with the query; this does not establish lifetime ownership.
/// Linux inode matches are association evidence, not a verified join to an earlier socket row.
/// Native failures (including races) fail the query instead of silently dropping descriptors.
pub fn listSocketDescriptors(
    processId: u32,
    timeout: Duration,
    maxRecords: usize,
) -> io::Result<socketDescriptors> {
    if processId == 0
        || processId > i32::MAX as u32
        || timeout.is_zero()
        || maxRecords == 0
        || maxRecords > 16384
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Descriptor query needs a valid PID, nonzero deadline and 1..=16384 record limit",
        ));
    }
    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Descriptor deadline is not representable",
        )
    })?;
    remaining(deadline)?;
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::listSocketDescriptors(processId, deadline, maxRecords)
    }
    #[cfg(target_os = "macos")]
    {
        crate::platform::macos::listSocketDescriptors(processId, deadline, maxRecords)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Process socket-descriptor enumeration is unavailable for this OS",
        ))
    }
}

/// One native process/descriptor query, not a retained descriptor or historical ownership proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct processSocketDetails {
    pub provider: &'static str,
    pub processId: u32,
    pub descriptor: u32,
    pub family: addressFamily,
    pub protocol: socketProtocol,
    pub nativeFamily: u32,
    pub record: socketRecord,
}
/// Inspects one visible socket descriptor: macOS libproc or Linux procfs/INET_DIAG association.
/// PID/descriptor reuse may race; this does not bind the result to a processHandle or earlier row.
/// Native opaque handles, packet contents, buffer contents and process names are not exported.
/// Deadline checks bound cooperative work; a synchronous native call may return late.
pub fn getProcessSocket(
    processId: u32,
    descriptor: u32,
    timeout: Duration,
) -> io::Result<processSocketDetails> {
    if processId == 0
        || processId > i32::MAX as u32
        || descriptor > i32::MAX as u32
        || timeout.is_zero()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Socket detail query needs a native PID/descriptor and nonzero deadline",
        ));
    }
    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Socket detail deadline is not representable",
        )
    })?;
    remaining(deadline)?;
    #[cfg(target_os = "macos")]
    {
        crate::platform::macos::getProcessSocket(processId, descriptor, deadline)
    }
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::getProcessSocket(processId, descriptor, deadline)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Per-descriptor socket details are unavailable for this OS",
        ))
    }
}

/// Socket associations observed while a retained process remained live at both checkpoints.
/// This does not pin descriptors, prevent exec/handle transfer, or prove exclusive ownership.
#[cfg(feature = "processSockets")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct processSocketSnapshot {
    pub identity: crate::system::processes::processIdentity,
    pub snapshot: socketSnapshot,
    /// Descriptor providers may report sockets outside supported TCP/UDP decoding.
    /// None means the provider does not classify descriptors at all (Windows/Linux table join).
    pub unclassifiedDescriptors: Option<usize>,
}
/// Reads one retained process's requested family/protocol associations with a shared deadline.
/// Lifetime exit at either checkpoint rejects the result; PID/descriptor/socket churn within
/// the query is still possible. Native permission/errors are not converted into empty results.
#[cfg(feature = "processSockets")]
pub fn listProcessSockets(
    process: &crate::system::processes::processHandle,
    family: addressFamily,
    protocol: socketProtocol,
    timeout: Duration,
    maxRecords: usize,
) -> io::Result<processSocketSnapshot> {
    if timeout.is_zero() || !(1..=16384).contains(&maxRecords) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Process socket query needs a positive deadline and 1..=16384 record limit",
        ));
    }
    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Process socket deadline overflows",
        )
    })?;
    remaining(deadline)?;
    if !process.isRunning()? {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Process has exited",
        ));
    }
    let processId = process.identity().processId;
    #[cfg(target_os = "linux")]
    let (snapshot, unclassifiedDescriptors) = crate::platform::linux::listProcessSockets(
        processId, family, protocol, deadline, maxRecords,
    )?;
    #[cfg(target_os = "windows")]
    let (snapshot, unclassifiedDescriptors) = crate::platform::windows::listProcessSockets(
        processId, family, protocol, deadline, maxRecords,
    )?;
    #[cfg(target_os = "macos")]
    let (snapshot, unclassifiedDescriptors) = crate::platform::macos::listProcessSockets(
        processId, family, protocol, deadline, maxRecords,
    )?;
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    let (snapshot, unclassifiedDescriptors) = {
        let _ = (processId, family, protocol);
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Process socket backend unavailable",
        ));
    };
    remaining(deadline)?;
    if !process.isRunning()? {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Process exited during socket query",
        ));
    }
    remaining(deadline)?;
    Ok(processSocketSnapshot {
        identity: process.identity().clone(),
        snapshot,
        unclassifiedDescriptors,
    })
}

#[cfg(feature = "processSockets")]
pub use super::scan::{
    processScanStop, processSocketAttempt, processSocketScan, scanMacosVisibleProcessSockets,
    scanProcessSockets, visibleProcessSocketScan, visibleSocketAttempt, visibleSocketFailure,
    visibleSocketScanStop,
};
