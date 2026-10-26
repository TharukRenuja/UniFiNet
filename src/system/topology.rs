//! Caller-driven native topology invalidations, not an exact object history.
#![allow(non_snake_case, non_camel_case_types)]
use std::io;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum topologyDomain {
    link,
    address,
    route,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum topologyChangeKind {
    changed,
    removed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct topologyChange {
    pub domain: topologyDomain,
    pub kind: topologyChangeKind,
}
#[derive(Debug)]
pub struct topologyBatch {
    pub changes: Vec<topologyChange>,
    /// Reread all subscribed domains; prior cached state may be incomplete.
    pub resyncRequired: bool,
    /// The receive budget was exhausted; call again to service pending notifications.
    pub budgetExhausted: bool,
}
/// Retains its creation network namespace. No worker thread or implicit configuration.
/// Linux AsFd supports caller-owned readiness loops; do not duplicate/read its socket
/// elsewhere because competing consumers can steal notifications without loss detection.
/// External receive/setsockopt calls can change queue behavior; the host owns that discipline.
#[non_exhaustive]
pub struct topologyWatcher {
    #[cfg(target_os = "linux")]
    native: crate::platform::linux::topology::nativeWatcher,
}
/// Subscribe before collecting initial snapshots. The first batch requests resynchronization.
/// Linux subscribes to link and IPv4/IPv6 address/route changes. Other OSes are Unsupported.
/// Notifications are invalidations: repeated updates may be coalesced by the OS and silence
/// does not prove unchanged topology. Subscribe/snapshot/drain is not an atomic snapshot.
pub fn openTopologyWatcher() -> io::Result<topologyWatcher> {
    #[cfg(target_os = "linux")]
    {
        Ok(topologyWatcher {
            native: crate::platform::linux::topology::nativeWatcher::open()?,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Native topology notifications unavailable",
        ))
    }
}
impl topologyWatcher {
    /// Nonblocking read, at most 32 datagrams of 64 KiB and 1..=256 output records.
    /// Loss, malformed records and discarded events require fresh snapshots. Native errors
    /// are retained; following an error callers must also discard cached state.
    pub fn readChanges(&mut self, maxEvents: usize) -> io::Result<topologyBatch> {
        if !(1..=256).contains(&maxEvents) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Topology limit must be 1..=256",
            ));
        }
        #[cfg(target_os = "linux")]
        {
            self.native.read(maxEvents)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Native topology notifications unavailable",
            ))
        }
    }
}

#[cfg(target_os = "linux")]
impl std::os::fd::AsFd for topologyWatcher {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.native.as_fd()
    }
}
