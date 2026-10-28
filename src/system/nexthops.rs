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

/// Referenced native graph, not flattened paths or a forwarding decision. Cycles/duplicate
/// edges remain in borrowed objects; each ID is visited once. Missing IDs are not native absence
/// proof when snapshots were truncated or collected at different times from route records.
#[derive(Debug)]
pub struct nextHopResolution<'a> {
    pub objects: Vec<&'a nextHopObject>,
    pub missingIds: Vec<u32>,
    /// Input truncation or traversal budget exhausted; unresolved pending IDs are not missingIds.
    pub truncated: bool,
}
impl nextHopSnapshot {
    /// Pure reference join for a route's nextHopId. Preserves all native group semantics.
    /// At most16384 input objects,65536 member edges and1..16384 visited IDs. Rejects duplicate/
    /// zero identities. No I/O, native mutation, weight interpretation or snapshot atomicity.
    pub fn resolve(&self, id: u32, maxObjects: usize) -> io::Result<nextHopResolution<'_>> {
        use std::collections::{BTreeMap, BTreeSet};
        if id == 0 || !(1..=16384).contains(&maxObjects) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Expected a nonzero next-hop ID and1..16384 visit limit",
            ));
        }
        if self.records.len() > 16384 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Next-hop snapshot exceeds object bound",
            ));
        }
        let mut index = BTreeMap::new();
        let mut edges = 0usize;
        for object in &self.records {
            edges = edges.saturating_add(object.members.len());
            if edges > 65536
                || object.id == 0
                || index.insert(object.id, object).is_some()
                || object.members.iter().any(|member| member.id == 0)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Invalid or oversized next-hop graph",
                ));
            }
        }
        let mut result = nextHopResolution {
            objects: Vec::new(),
            missingIds: Vec::new(),
            truncated: self.truncated,
        };
        let mut visited = BTreeSet::new();
        let mut pending = vec![id];
        while let Some(id) = pending.pop() {
            if visited.contains(&id) {
                continue;
            }
            if visited.len() == maxObjects {
                result.truncated = true;
                break;
            }
            visited.insert(id);
            match index.get(&id) {
                Some(object) => {
                    result.objects.push(*object);
                    pending.extend(object.members.iter().rev().map(|member| member.id));
                }
                None => result.missingIds.push(id),
            }
        }
        Ok(result)
    }
}

/// One native resilient-group bucket assignment. No forwarding or flow affinity is inferred.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct nextHopBucket {
    pub groupId: u32,
    pub index: u16,
    pub nextHopId: u32,
    /// Raw kernel clock_t ticks, not milliseconds.
    pub idleTimeClockTicks: Option<u64>,
    pub nativeFamily: u8,
    pub nativeScope: u8,
    pub nativeProtocol: u8,
    pub nativeFlags: u32,
    pub unhandledAttributes: Vec<u16>,
    pub unhandledBucketAttributes: Vec<u16>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct nextHopBucketSnapshot {
    pub provider: &'static str,
    pub records: Vec<nextHopBucket>,
    pub truncated: bool,
}
/// Read-only dump of resilient next-hop buckets in the current network namespace.
/// Separate from route/object snapshots; concurrent changes can make joins inconsistent.
/// Bounds1..=16384 records and a positive cooperative deadline; use a worker thread.
/// Linux native errors are retained; other OSes return Unsupported.
pub fn listNextHopBuckets(
    timeout: Duration,
    maxRecords: usize,
) -> io::Result<nextHopBucketSnapshot> {
    if timeout.is_zero() || !(1..=16384).contains(&maxRecords) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Bucket query needs positive timeout and1..=16384 records",
        ));
    }
    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Bucket deadline is not representable",
        )
    })?;
    remaining(deadline)?;
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::listNextHopBuckets(deadline, maxRecords)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Native next-hop buckets unavailable for this OS",
        ))
    }
}
