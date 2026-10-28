//! Caller-driven native topology invalidations, not an exact object history.
#![allow(non_snake_case, non_camel_case_types)]
use std::io;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum topologyDomain {
    link,
    address,
    route,
    /// Next-hop objects/groups or bucket assignments need fresh snapshots.
    nextHop,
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
/// Linux/macOS AsFd supports caller-owned readiness loops; do not duplicate/read its socket
/// elsewhere because competing consumers can steal notifications without loss detection.
/// External receive/setsockopt calls can change queue behavior; the host owns that discipline.
#[non_exhaustive]
pub struct topologyWatcher {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    native: nativeBackend,
}
#[cfg(target_os = "linux")]
use crate::platform::linux::topology::nativeWatcher as nativeBackend;
#[cfg(target_os = "macos")]
use crate::platform::macos::topology::nativeWatcher as nativeBackend;
#[cfg(windows)]
use crate::platform::windows::topology::nativeWatcher as nativeBackend;
#[cfg(windows)]
pub use crate::platform::windows::topology::windowsTopologyError;
/// Subscribe before collecting initial snapshots. The first batch requests resynchronization.
/// Linux subscribes to link and IPv4/IPv6 address/route changes. macOS subscribes to routing-socket
/// link/address/route invalidations and, because BSD routing sockets can drop queued broadcasts
/// silently, hosts must periodically reconcile snapshots even without a resync signal. Windows uses bounded
/// IP Helper callback invalidations on OS threads; it creates no library worker thread.
/// Notifications are invalidations: repeated updates may be coalesced by the OS and silence
/// does not prove unchanged topology. Subscribe/snapshot/drain is not an atomic snapshot.
pub fn openTopologyWatcher() -> io::Result<topologyWatcher> {
    #[cfg(target_os = "linux")]
    {
        Ok(topologyWatcher {
            native: crate::platform::linux::topology::nativeWatcher::open()?,
        })
    }
    #[cfg(target_os = "macos")]
    {
        Ok(topologyWatcher {
            native: crate::platform::macos::topology::nativeWatcher::open()?,
        })
    }
    #[cfg(windows)]
    {
        Ok(topologyWatcher {
            native: nativeBackend::open()?,
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Native topology notifications unavailable",
        ))
    }
}
/// Subscribe only to Linux next-hop object/group and emitted bucket invalidations.
/// Uses RTNLGRP_NEXTHOP; native unsupported-kernel/permission errors propagate. Other OSes
/// return Unsupported, with no polling fallback. Shares existing read bounds/loss semantics.
/// Subscribe before reading next-hop snapshots; initial/loss batches require rereading objects
/// and buckets. Notifications may coalesce and do not include exact member history or promise
/// every autonomous bucket migration is emitted. Periodic reconciliation remains necessary.
pub fn openNextHopWatcher() -> io::Result<topologyWatcher> {
    #[cfg(target_os = "linux")]
    {
        Ok(topologyWatcher {
            native: nativeBackend::openNextHops()?,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Native next-hop notifications unavailable",
        ))
    }
}

impl topologyWatcher {
    /// Explicit teardown. Windows cancellation can block for in-flight native callbacks.
    /// Failure is conservative: Drop retries cancellation and retains live callback memory
    /// if native cleanup cannot be acknowledged. No cancellation deadline is promised.
    pub fn close(mut self) -> io::Result<()> {
        #[cfg(windows)]
        {
            self.native.close()
        }
        #[cfg(not(windows))]
        {
            let _ = &mut self;
            Ok(())
        }
    }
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
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            self.native.read(maxEvents)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Native topology notifications unavailable",
            ))
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl std::os::fd::AsFd for topologyWatcher {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.native.as_fd()
    }
}

#[cfg(windows)]
impl std::os::windows::io::AsHandle for topologyWatcher {
    /// Borrowed manual-reset readiness event; wait only, never close/reset/set this handle.
    fn as_handle(&self) -> std::os::windows::io::BorrowedHandle<'_> {
        self.native.as_handle()
    }
}
