//! Native next-hop objects referenced by routes, separate from inline route paths.
#![allow(non_snake_case, non_camel_case_types)]
use super::timeout::remaining;
use std::{
    io,
    net::IpAddr,
    time::{Duration, Instant},
};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct nextHopMember {
    pub id: u32,
    /// Raw native weight bytes; high-byte meaning depends on kernel ABI/version.
    pub nativeWeightLow: u8,
    pub nativeWeightHigh: u8,
    pub nativeReserved: u16,
}
/// Raw Linux resilient-group metadata. Timers are kernel clock_t ticks, not milliseconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct resilientGroup {
    pub bucketCount: Option<u16>,
    pub idleTimerClockTicks: Option<u32>,
    pub unbalancedTimerClockTicks: Option<u32>,
    pub unbalancedTimeClockTicks: Option<u64>,
    pub unhandledAttributes: Vec<u16>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct nextHopObject {
    pub id: u32,
    /// Raw family; groups can be AF_UNSPEC rather than an IP family.
    pub nativeFamily: u8,
    pub nativeScope: u8,
    pub nativeProtocol: u8,
    pub nativeFlags: u32,
    pub interfaceIndex: Option<u32>,
    /// No synthesized IPv6 zone; use native interface evidence separately.
    pub gateway: Option<IpAddr>,
    pub blackhole: bool,
    pub forwardingDatabase: bool,
    pub groupType: Option<u16>,
    pub members: Vec<nextHopMember>,
    pub nativeOperationFlags: Option<u32>,
    pub resilient: Option<resilientGroup>,
    /// Untranslated native attribute IDs, including encapsulation data.
    pub unhandledAttributes: Vec<u16>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct nextHopSnapshot {
    pub provider: &'static str,
    pub records: Vec<nextHopObject>,
    pub truncated: bool,
}
/// Reads native objects without resolving references or predicting a forwarding path.
/// Linux queries all families, including unspecified group families. Other OSes are Unsupported.
/// Synchronous with a cooperative deadline; native calls can finish late. Use a worker thread.
pub fn listNextHopObjects(timeout: Duration, maxRecords: usize) -> io::Result<nextHopSnapshot> {
    if timeout.is_zero() || maxRecords == 0 || maxRecords > 16384 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Next-hop query needs nonzero timeout and 1..=16384 records",
        ));
    }
    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Next-hop deadline is not representable",
        )
    })?;
    remaining(deadline)?;
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::listNextHopObjects(deadline, maxRecords)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Native next-hop object backend unavailable for this OS",
        ))
    }
}
