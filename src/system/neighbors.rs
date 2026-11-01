//! Passive IP neighbor-cache snapshots; no discovery probes or cache changes.
#![allow(non_snake_case, non_camel_case_types)]
use super::{addressFamily, timeout::remaining};
use std::{
    io,
    net::IpAddr,
    time::{Duration, Instant},
};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum neighborState {
    unknown,
    none,
    incomplete,
    reachable,
    stale,
    delay,
    probe,
    failed,
    unreachable,
    noArp,
    permanent,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct neighborRecord {
    pub interfaceIndex: u32,
    /// macOS routing-header interface, which can differ from the AF_LINK neighbor interface.
    /// Other providers do not expose a separate routing-header index.
    pub nativeRouteInterfaceIndex: Option<u32>,
    pub address: IpAddr,
    /// Native per-address scope, if reported. Interface index remains separate.
    pub scopeId: Option<u32>,
    /// Variable-length native link address; not necessarily a six-byte Ethernet MAC.
    pub linkAddress: Option<Vec<u8>>,
    pub state: neighborState,
    /// Provider-specific state and flag values; do not compare codes across providers.
    /// None means the provider did not expose a native state code; Some(0) remains native zero.
    pub nativeState: Option<u32>,
    pub nativeFlags: u32,
    pub isRouter: Option<bool>,
    /// Linux NDA_CACHEINFO ages in native USER_HZ clock ticks; absent on other providers.
    pub cacheAges: Option<neighborCacheAges>,
}
/// Elapsed ages at the native dump, not timestamps or reachability guarantees.
/// Linux converts internal jiffies to USER_HZ clock ticks; u32 wrap is retained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct neighborCacheAges {
    pub confirmedTicks: u32,
    pub usedTicks: u32,
    pub updatedTicks: u32,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct neighborSnapshot {
    pub provider: &'static str,
    pub family: addressFamily,
    pub records: Vec<neighborRecord>,
    pub truncated: bool,
}
/// Reads one native family cache with explicit bounds, without contacting neighbors.
/// A cache row is not proof of a device's current presence, trust or internet reachability.
/// Synchronous OS work may exceed the timeout; use a worker thread.
pub fn listNeighbors(
    family: addressFamily,
    timeout: Duration,
    maxRecords: usize,
) -> io::Result<neighborSnapshot> {
    if timeout.is_zero() || maxRecords == 0 || maxRecords > 16384 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Neighbor query needs a nonzero timeout and 1..=16384 record limit",
        ));
    }
    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Neighbor deadline is not representable",
        )
    })?;
    remaining(deadline)?;
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::listNeighbors(family, deadline, maxRecords)
    }
    #[cfg(target_os = "windows")]
    {
        crate::platform::windows::listNeighbors(family, deadline, maxRecords)
    }
    #[cfg(target_os = "macos")]
    {
        crate::platform::macos::listNeighbors(family, deadline, maxRecords)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = family;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Neighbor inspection backend is unavailable for this OS",
        ))
    }
}
