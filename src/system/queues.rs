//! Queue-discipline identity inventory, not a complete shaping policy or effective rate.
#![allow(non_camel_case_types, non_snake_case)]
use std::{
    io,
    time::{Duration, Instant},
};
/// Native Linux queue counters; samples can wrap and are not accounting continuity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct queueCounters {
    pub queuedPackets: u32,
    pub backlogBytes: u32,
    pub droppedPackets: u32,
    pub requeues: u32,
    pub overlimits: u32,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct priorityBandConfiguration {
    pub bands: u8,
    pub priorityMap: [u8; 16],
}
/// Native FQ-CoDel settings; missing values remain unreported.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct fairQueueConfiguration {
    pub targetMicros: Option<u32>,
    pub intervalMicros: Option<u32>,
    pub packetLimit: Option<u32>,
    pub memoryLimitBytes: Option<u32>,
    pub ecn: Option<bool>,
    pub unknownAttributes: Vec<u16>,
}
/// Configured FIFO capacity, preserving native zero and its unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum fifoCapacity {
    packets(u32),
    bytes(u32),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct queueDiscipline {
    pub fairQueue: Option<fairQueueConfiguration>,
    pub fifoCapacity: Option<fifoCapacity>,
    /// Decoded Linux PRIO options when reported; absent for other queue kinds.
    pub priorityBands: Option<priorityBandConfiguration>,
    pub interfaceIndex: u32,
    pub nativeFamily: u8,
    pub nativeHandle: u32,
    pub nativeParent: u32,
    pub nativeInfo: u32,
    pub nativeKind: Option<String>,
    /// TCA_STATS2/TCA_STATS_QUEUE only; None means unreported, not zero.
    pub counters: Option<queueCounters>,
    /// Attribute IDs whose payload/semantics are not interpreted, including options/statistics.
    pub unmodeledAttributes: Vec<u16>,
}
#[derive(Clone, Debug)]
pub struct queueSnapshot {
    pub records: Vec<queueDiscipline>,
    pub truncated: bool,
    pub queryStarted: Instant,
    pub queryFinished: Instant,
}
/// Read Linux rtnetlink qdisc identities in the caller's current network namespace.
/// Other OSes return Unsupported; qWAVE/socket QoS are not equivalent global inventories.
/// No configuration, rate inference, process attribution or ownership claim.
pub fn listQueueDisciplines(timeout: Duration, maxRecords: usize) -> io::Result<queueSnapshot> {
    let queryStarted = Instant::now();
    if timeout.is_zero() || !(1..=16384).contains(&maxRecords) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Queue query requires timeout and1..=16384 records",
        ));
    }
    let deadline = queryStarted
        .checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Invalid queue deadline"))?;
    #[cfg(target_os = "linux")]
    {
        let (records, truncated) = crate::platform::linux::queues::read(deadline, maxRecords)?;
        crate::system::timeout::remaining(deadline)?;
        Ok(queueSnapshot {
            records,
            truncated,
            queryStarted,
            queryFinished: Instant::now(),
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Native queue inventory unavailable",
        ))
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn budgets() {
        for timeout in [Duration::ZERO, Duration::MAX] {
            assert_eq!(
                listQueueDisciplines(timeout, 1).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        for limit in [0, 16385] {
            assert_eq!(
                listQueueDisciplines(Duration::from_secs(1), limit)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }
}
