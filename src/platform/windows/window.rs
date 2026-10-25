//! Bounded caller-driven Windows flow collection; no worker or controller ownership.
#![allow(non_snake_case, non_camel_case_types)]
use crate::observe::{
    traffic::decodedFlowEvent,
    window::{flowWindow, flowWindowBatch},
};
use std::{
    io,
    sync::{Arc, Mutex, TryLockError},
};
struct state {
    window: flowWindow,
    failure: Option<io::Error>,
}
/// Retained event deltas, not a liveness or complete-coverage indicator.
/// Hosts must authorize readers before exposing this system-wide traffic evidence.
pub struct windowsFlowReader {
    inner: Arc<Mutex<state>>,
    #[cfg(windows)]
    source: Option<(Arc<()>, super::consumer::windowsTraceCancellation)>,
}
impl windowsFlowReader {
    pub(super) fn new(capacity: usize) -> io::Result<Self> {
        Ok(Self {
            inner: Arc::new(Mutex::new(state {
                window: flowWindow::new(capacity, None)?,
                failure: None,
            })),
            #[cfg(windows)]
            source: None,
        })
    }
    fn receive(&self, event: io::Result<decodedFlowEvent>) -> bool {
        if event.as_ref().is_err_and(|error| {
            error.kind() == io::ErrorKind::Unsupported && error.raw_os_error().is_none()
        }) {
            return true;
        }
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        if inner.failure.is_some() {
            return false;
        }
        match event.and_then(|event| inner.window.record(event)) {
            Ok(_) => true,
            Err(error) => {
                inner.failure = Some(error);
                false
            }
        }
    }
    /// Shared event-window readout with measured losses from this reader's controller.
    /// Status/count snapshots are not atomic. Errors occur before draining records.
    #[cfg(windows)]
    pub fn readFlowData(
        &mut self,
        controller: &mut super::trace::windowsTraceController,
        limit: usize,
    ) -> io::Result<crate::observe::traffic::flowReadout> {
        if !(1..=16384).contains(&limit) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid flow read limit",
            ));
        }
        let (owner, token) = self.source.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Windows flow reader is not attached",
            )
        })?;
        requireOwner(owner, &controller.owner)?;
        token.readPhase().requireReadable()?;
        let status = controller.readStatus()?;
        let losses = token.readDecodeCounts()?.lossReport(&status);
        let window = self.readFlows(limit)?;
        Ok(crate::observe::traffic::flowReadout::eventWindow {
            window,
            losses: Some(losses),
        })
    }
    /// Drain at most 1..=16384 keys; capacity drops are reported by the shared batch.
    /// WouldBlock leaves the window unchanged. Decoder/aggregation failure denies reads.
    /// Reads after close may drain retained records; they do not prove ongoing collection.
    pub fn readFlows(&mut self, limit: usize) -> io::Result<flowWindowBatch> {
        if !(1..=16384).contains(&limit) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid flow read limit",
            ));
        }
        #[cfg(windows)]
        if let Some((_, token)) = &self.source {
            token.readPhase().requireReadable()?;
        }
        let mut inner = self.inner.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => {
                io::Error::new(io::ErrorKind::WouldBlock, "Windows flow collection is busy")
            }
            TryLockError::Poisoned(_) => {
                io::Error::other("Windows flow collection state is poisoned")
            }
        })?;
        if let Some(error) = &inner.failure {
            return Err(match error.raw_os_error() {
                Some(code) => io::Error::from_raw_os_error(code),
                None => io::Error::new(error.kind(), "Windows flow collection failed"),
            });
        }
        inner.window.takeLimited(limit)
    }
}
fn requireOwner(expected: &Arc<()>, actual: &Arc<()>) -> io::Result<()> {
    if !Arc::ptr_eq(expected, actual) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Windows flow controller does not match reader",
        ));
    }
    Ok(())
}
/// Open on the authorized caller's chosen thread, then call consumer.process() explicitly.
/// Capacity is 1..=16384 keys; native and decoder loss counts remain on the consumer token.
#[cfg(windows)]
pub fn openWindowsFlowConsumer(
    controller: &mut super::trace::windowsTraceController,
    capacity: usize,
) -> io::Result<(super::consumer::windowsTraceConsumer, windowsFlowReader)> {
    let mut reader = windowsFlowReader::new(capacity)?;
    let writer = windowsFlowReader {
        inner: reader.inner.clone(),
        source: None,
    };
    let consumer =
        super::consumer::openWindowsTraceConsumer(controller, move |event| writer.receive(event))?;
    reader.source = Some((controller.owner.clone(), consumer.cancellation()));
    Ok((consumer, reader))
}
#[cfg(test)]
mod checks {
    use super::*;
    use crate::{
        observe::traffic::{flowSample, trafficIdentity},
        system::{addressFamily, socketEndpoint, socketProtocol},
    };
    fn event(index: u64, port: u16) -> decodedFlowEvent {
        decodedFlowEvent {
            byteBasis: "fixtureBytes",
            flow: flowSample {
                sampleIndex: index,
                nativeSocketCookie: None,
                family: addressFamily::ipv4,
                protocol: socketProtocol::udp,
                localEndpoint: socketEndpoint {
                    address: "192.0.2.1".parse().unwrap(),
                    port: 1234,
                    scopeId: None,
                },
                remoteEndpoint: socketEndpoint {
                    address: "198.51.100.1".parse().unwrap(),
                    port,
                    scopeId: None,
                },
                identity: trafficIdentity::processIdOnly { processId: 7 },
                sentBytes: 10,
                receivedBytes: 2,
            },
        }
    }
    #[test]
    fn boundedDeliveryDrainsAndExposesFailures() {
        assert!(windowsFlowReader::new(0).is_err());
        assert!(windowsFlowReader::new(16385).is_err());
        let mut reader = windowsFlowReader::new(1).unwrap();
        assert!(reader.receive(Err(io::Error::new(io::ErrorKind::Unsupported, "header"))));
        assert!(reader.receive(Ok(event(0, 53))));
        assert!(reader.receive(Ok(event(1, 54))));
        assert!(reader.receive(Ok(event(2, 53))));
        assert!(reader.readFlows(0).is_err());
        let batch = reader.readFlows(1).unwrap();
        assert_eq!(batch.capacityDroppedEvents, 1);
        assert_eq!(batch.records.len(), 1);
        assert_eq!(batch.records[0].flow.sentBytes, 20);
        assert_eq!(batch.records[0].flow.receivedBytes, 4);
        assert_eq!(batch.processTimeBasis, None);
        assert!(reader.readFlows(1).unwrap().records.is_empty());
        assert!(reader.receive(Ok(event(3, 53))));
        assert!(!reader.receive(Err(io::Error::from_raw_os_error(50))));
        assert!(!reader.receive(Ok(event(4, 53))));
        assert_eq!(reader.readFlows(1).unwrap_err().raw_os_error(), Some(50));
    }
    #[test]
    fn queryOwnerRejectsForeignControllersWithoutDraining() {
        let owner = Arc::new(());
        let retained = owner.clone();
        let foreign = Arc::new(());
        let mut reader = windowsFlowReader::new(1).unwrap();
        assert!(reader.receive(Ok(event(0, 53))));
        requireOwner(&owner, &retained).unwrap();
        assert_eq!(
            requireOwner(&owner, &foreign).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        drop(owner);
        requireOwner(&retained, &retained.clone()).unwrap();
        assert_eq!(reader.readFlows(1).unwrap().records.len(), 1);
    }
    #[test]
    fn aggregationFailureAndBusyReadsAreVisible() {
        let mut reader = windowsFlowReader::new(1).unwrap();
        let shared = reader.inner.clone();
        let guard = shared.lock().unwrap();
        assert_eq!(
            reader.readFlows(1).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(guard);
        assert!(reader.receive(Ok(event(0, 53))));
        assert!(!reader.receive(Ok(event(0, 53))));
        assert_eq!(
            reader.readFlows(1).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
