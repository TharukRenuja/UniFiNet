//! Bounded per-window event-delta totals; no native collection, persistence or timestamps.
#![allow(non_snake_case, non_camel_case_types)]
use super::traffic::{decodedFlowEvent, flowSample, trafficIdentity};
use crate::system::{addressFamily, socketEndpoint, socketProtocol};
use std::{collections::HashMap, io, net::IpAddr};
#[derive(Clone, Hash, PartialEq, Eq)]
struct flowKey {
    family: addressFamily,
    protocol: socketProtocol,
    nativeSocketCookie: Option<u64>,
    localEndpoint: socketEndpoint,
    remoteEndpoint: socketEndpoint,
    identity: trafficIdentity,
    byteBasis: &'static str,
}
struct totals {
    sampleIndex: u64,
    sentBytes: u64,
    receivedBytes: u64,
}
/// Drained deltas, not lifetime connection totals. Record order is unspecified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct flowWindowBatch {
    pub records: Vec<decodedFlowEvent>,
    /// Local capacity drops only; native provider/decoder losses remain separate.
    pub capacityDroppedEvents: u64,
    pub processTimeBasis: Option<&'static str>,
    /// Keys retained for a later read, at the moment this drain completed.
    pub remainingRecords: usize,
}
pub struct flowWindow {
    capacity: usize,
    entries: HashMap<flowKey, totals>,
    lastIndex: Option<u64>,
    capacityDroppedEvents: u64,
    processTimeBasis: Option<&'static str>,
}
fn validBasis(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
impl flowWindow {
    /// One window owner per collection stream/session. Supply native process-start units only
    /// when known; PID-only streams need no process clock. A new session needs a fresh instance.
    pub fn new(capacity: usize, processTimeBasis: Option<&'static str>) -> io::Result<Self> {
        if !(1..=16384).contains(&capacity)
            || processTimeBasis.is_some_and(|basis| !validBasis(basis))
        {
            return Err(invalid(
                "Invalid flow window capacity or process-time basis",
            ));
        }
        Ok(Self {
            capacity,
            entries: HashMap::with_capacity(capacity),
            lastIndex: None,
            capacityDroppedEvents: 0,
            processTimeBasis,
        })
    }
    /// True means accounted; false means a new key was dropped at capacity. Existing keys
    /// still update when full. Errors leave totals, sequence and drop counts unchanged.
    /// Indices must increase across records and drains; gaps do not by themselves prove loss.
    pub fn record(&mut self, event: decodedFlowEvent) -> io::Result<bool> {
        let flow = event.flow;
        if !validBasis(event.byteBasis)
            || self
                .lastIndex
                .is_some_and(|index| flow.sampleIndex <= index)
        {
            return Err(invalid("Invalid flow basis or non-increasing event index"));
        }
        if !matches!(
            (
                flow.family,
                flow.localEndpoint.address,
                flow.remoteEndpoint.address
            ),
            (addressFamily::ipv4, IpAddr::V4(_), IpAddr::V4(_))
                | (addressFamily::ipv6, IpAddr::V6(_), IpAddr::V6(_))
        ) {
            return Err(invalid("Flow family does not match endpoint addresses"));
        }
        if flow.nativeSocketCookie == Some(0)
            || match flow.identity {
                trafficIdentity::processIdOnly { processId } => processId == 0,
                trafficIdentity::operation {
                    processId,
                    processStart,
                } => processId == 0 || processStart == 0 || self.processTimeBasis.is_none(),
                _ => false,
            }
        {
            return Err(invalid(
                "Invalid flow identity or missing process-time basis",
            ));
        }
        let key = flowKey {
            family: flow.family,
            protocol: flow.protocol,
            nativeSocketCookie: flow.nativeSocketCookie,
            localEndpoint: flow.localEndpoint,
            remoteEndpoint: flow.remoteEndpoint,
            identity: flow.identity,
            byteBasis: event.byteBasis,
        };
        let overflow =
            || io::Error::new(io::ErrorKind::InvalidData, "Flow window counter overflow");
        let accounted = if let Some(existing) = self.entries.get_mut(&key) {
            let sent = existing
                .sentBytes
                .checked_add(flow.sentBytes)
                .ok_or_else(overflow)?;
            let received = existing
                .receivedBytes
                .checked_add(flow.receivedBytes)
                .ok_or_else(overflow)?;
            existing.sentBytes = sent;
            existing.receivedBytes = received;
            existing.sampleIndex = flow.sampleIndex;
            true
        } else if self.entries.len() == self.capacity {
            self.capacityDroppedEvents = self
                .capacityDroppedEvents
                .checked_add(1)
                .ok_or_else(overflow)?;
            false
        } else {
            self.entries.insert(
                key,
                totals {
                    sampleIndex: flow.sampleIndex,
                    sentBytes: flow.sentBytes,
                    receivedBytes: flow.receivedBytes,
                },
            );
            true
        };
        self.lastIndex = Some(flow.sampleIndex);
        Ok(accounted)
    }
    /// Drains totals and local capacity-drop counts, retaining the stream replay guard.
    /// Repeated tuples/PIDs can represent multiple native lifetimes; no lifetime is inferred.
    pub fn take(&mut self) -> flowWindowBatch {
        let records = self.entries.drain().map(flowEvent).collect();
        self.batch(records)
    }
    /// Drains at most 1..=16384 keys without discarding the remainder. Pages are not
    /// a frozen snapshot if producers add/update records between calls; order is unspecified.
    pub fn takeLimited(&mut self, limit: usize) -> io::Result<flowWindowBatch> {
        if !(1..=16384).contains(&limit) {
            return Err(invalid("Invalid flow window read limit"));
        }
        let keys: Vec<_> = self.entries.keys().take(limit).cloned().collect();
        let records = keys
            .into_iter()
            .map(|key| {
                flowEvent(
                    self.entries
                        .remove_entry(&key)
                        .expect("Selected flow key must remain present"),
                )
            })
            .collect();
        Ok(self.batch(records))
    }
    fn batch(&mut self, records: Vec<decodedFlowEvent>) -> flowWindowBatch {
        flowWindowBatch {
            records,
            capacityDroppedEvents: std::mem::take(&mut self.capacityDroppedEvents),
            processTimeBasis: self.processTimeBasis,
            remainingRecords: self.entries.len(),
        }
    }
}
fn flowEvent((key, totals): (flowKey, totals)) -> decodedFlowEvent {
    decodedFlowEvent {
        byteBasis: key.byteBasis,
        flow: flowSample {
            sampleIndex: totals.sampleIndex,
            nativeSocketCookie: key.nativeSocketCookie,
            family: key.family,
            protocol: key.protocol,
            localEndpoint: key.localEndpoint,
            remoteEndpoint: key.remoteEndpoint,
            identity: key.identity,
            sentBytes: totals.sentBytes,
            receivedBytes: totals.receivedBytes,
        },
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    fn event(index: u64) -> decodedFlowEvent {
        decodedFlowEvent {
            byteBasis: "fixtureBytes",
            flow: flowSample {
                sampleIndex: index,
                nativeSocketCookie: None,
                family: addressFamily::ipv4,
                protocol: socketProtocol::udp,
                localEndpoint: socketEndpoint {
                    address: "192.0.2.1".parse().unwrap(),
                    port: 12345,
                    scopeId: None,
                },
                remoteEndpoint: socketEndpoint {
                    address: "198.51.100.2".parse().unwrap(),
                    port: 53,
                    scopeId: None,
                },
                identity: trafficIdentity::processIdOnly { processId: 456789 },
                sentBytes: 10,
                receivedBytes: 2,
            },
        }
    }
    #[test]
    fn capacityDropsDoNotBlockExistingTotalsAndDrainRetainsReplayGuard() {
        let mut window = flowWindow::new(1, None).unwrap();
        assert!(window.record(event(0)).unwrap());
        let mut other = event(1);
        other.flow.remoteEndpoint.port = 54;
        assert!(!window.record(other.clone()).unwrap());
        assert!(window.record(event(2)).unwrap());
        let batch = window.take();
        assert_eq!(batch.capacityDroppedEvents, 1);
        assert_eq!(
            (
                batch.records[0].flow.sentBytes,
                batch.records[0].flow.receivedBytes
            ),
            (20, 4)
        );
        assert_eq!(batch.records[0].flow.sampleIndex, 2);
        assert_eq!(window.take().capacityDroppedEvents, 0);
        assert!(window.record(event(2)).is_err());
        other.flow.sampleIndex = 3;
        assert!(window.record(other).unwrap());
        assert!(!format!("{batch:?}").contains("456789"));
        assert!(!format!("{batch:?}").contains("192.0.2.1"));
    }
    #[test]
    fn identityBasisProtocolCookieAndScopeRemainSeparate() {
        let mut window = flowWindow::new(16, Some("fixtureStartTicks")).unwrap();
        let mut events = vec![event(0); 6];
        events[1].flow.identity = trafficIdentity::operation {
            processId: 456789,
            processStart: 7,
        };
        events[2].byteBasis = "otherBytes";
        events[3].flow.protocol = socketProtocol::tcp;
        events[4].flow.nativeSocketCookie = Some(9);
        events[5].flow.localEndpoint.scopeId = Some(42);
        for (index, mut event) in events.into_iter().enumerate() {
            event.flow.sampleIndex = index as u64;
            assert!(window.record(event).unwrap());
        }
        let batch = window.take();
        assert_eq!(batch.records.len(), 6);
        assert_eq!(batch.processTimeBasis, Some("fixtureStartTicks"));
    }
    #[test]
    fn overflowIsAtomicAndTheSameIndexCanBeCorrected() {
        let mut window = flowWindow::new(1, None).unwrap();
        let mut first = event(0);
        first.flow.sentBytes = u64::MAX - 2;
        first.flow.receivedBytes = u64::MAX - 1;
        window.record(first).unwrap();
        let mut next = event(1);
        next.flow.sentBytes = 1;
        next.flow.receivedBytes = 2;
        assert_eq!(
            window.record(next.clone()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        next.flow.receivedBytes = 1;
        assert!(window.record(next).unwrap());
        let batch = window.take();
        assert_eq!(
            (
                batch.records[0].flow.sentBytes,
                batch.records[0].flow.receivedBytes
            ),
            (u64::MAX - 1, u64::MAX)
        );
    }
    #[test]
    fn limitedDrainsRetainAllRowsAndReportDropsOnlyOnce() {
        let mut window = flowWindow::new(3, None).unwrap();
        for index in 0..4 {
            let mut record = event(index);
            record.flow.remoteEndpoint.port += index as u16;
            assert_eq!(window.record(record).unwrap(), index < 3);
        }
        assert!(window.takeLimited(0).is_err());
        assert!(window.takeLimited(16385).is_err());
        let mut ports = Vec::new();
        for page in 0..3 {
            let batch = window.takeLimited(1).unwrap();
            assert_eq!(batch.records.len(), 1);
            assert_eq!(batch.remainingRecords, 2 - page);
            assert_eq!(batch.capacityDroppedEvents, if page == 0 { 1 } else { 0 });
            ports.push(batch.records[0].flow.remoteEndpoint.port);
        }
        ports.sort_unstable();
        assert_eq!(ports, vec![53, 54, 55]);
        assert!(window.record(event(3)).is_err());
        assert!(window.record(event(4)).unwrap());
        assert_eq!(window.take().remainingRecords, 0);
    }
    #[test]
    fn invalidInputAndDropOverflowDoNotAdvanceTheStream() {
        for (capacity, basis) in [(0, None), (16385, None), (1, Some("bad_basis"))] {
            assert!(
                matches!(flowWindow::new(capacity, basis), Err(error) if error.kind() == io::ErrorKind::InvalidInput)
            );
        }
        let mut window = flowWindow::new(1, None).unwrap();
        window.record(event(0)).unwrap();
        let mut bad = event(1);
        bad.flow.family = addressFamily::ipv6;
        assert!(window.record(bad).is_err());
        let mut bad = event(1);
        bad.flow.identity = trafficIdentity::operation {
            processId: 1,
            processStart: 1,
        };
        assert!(window.record(bad).is_err());
        let mut bad = event(1);
        bad.flow.nativeSocketCookie = Some(0);
        assert!(window.record(bad).is_err());
        let mut bad = event(1);
        bad.flow.identity = trafficIdentity::processIdOnly { processId: 0 };
        assert!(window.record(bad).is_err());
        let mut bad = event(1);
        bad.byteBasis = "bad basis";
        assert!(window.record(bad).is_err());
        window.capacityDroppedEvents = u64::MAX;
        let mut other = event(1);
        other.flow.remoteEndpoint.port = 54;
        assert!(window.record(other).is_err());
        assert_eq!(window.lastIndex, Some(0));
        assert_eq!(window.capacityDroppedEvents, u64::MAX);
        assert!(window.record(event(1)).unwrap());
    }
}
