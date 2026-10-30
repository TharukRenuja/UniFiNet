//! Native route snapshots, distinct from policy rules and forwarding decisions.
#![allow(non_snake_case, non_camel_case_types)]
use super::{addressFamily, timeout::remaining};
use std::{
    io,
    net::IpAddr,
    time::{Duration, Instant},
};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct routePrefix {
    pub address: IpAddr,
    pub prefixLength: u8,
    pub scopeId: Option<u32>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct routeGateway {
    pub address: IpAddr,
    pub scopeId: Option<u32>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct routeNextHop {
    pub interfaceIndex: Option<u32>,
    pub gateway: Option<routeGateway>,
    /// Native weighted multipath only; not inferred for direct routes.
    pub weight: Option<u16>,
    /// Raw Linux rtnh_hops; interpretation depends on route type (e.g. multicast threshold).
    pub nativeHops: Option<u8>,
    pub nativeFlags: Option<u32>,
    pub unhandledAttributes: Vec<u16>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct routeRecord {
    pub destination: routePrefix,
    pub source: Option<routePrefix>,
    pub preferredSource: Option<IpAddr>,
    pub tableId: Option<u32>,
    /// Linux priority or Windows route metric offset, excluding interface metric.
    pub metric: Option<u32>,
    pub nativeKind: Option<u32>,
    pub nativeProtocol: Option<u32>,
    pub nativeScope: Option<u32>,
    pub nativeFlags: Option<u32>,
    pub typeOfService: Option<u8>,
    /// Native next-hop object/group reference; not automatically expanded.
    pub nextHopId: Option<u32>,
    pub directNextHop: Option<routeNextHop>,
    /// Explicit native multipath entries, kept separate from any top-level path.
    pub nextHops: Vec<routeNextHop>,
    /// Native attribute IDs omitted from translation, not evidence of full semantic coverage.
    pub unhandledAttributes: Vec<u16>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct routeSnapshot {
    pub provider: &'static str,
    pub family: addressFamily,
    pub records: Vec<routeRecord>,
    pub truncated: bool,
}
/// Reads one IP family in the native context visible to this process.
/// Does not change routes, resolve policy rules or predict a forwarding decision.
/// Native work is blocking and can finish after the requested deadline; use a worker thread.
pub fn listRoutes(
    family: addressFamily,
    timeout: Duration,
    maxRecords: usize,
) -> io::Result<routeSnapshot> {
    if timeout.is_zero() || maxRecords == 0 || maxRecords > 16384 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Route query needs a nonzero timeout and 1..=16384 record limit",
        ));
    }
    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Route deadline is not representable",
        )
    })?;
    remaining(deadline)?;
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::listRoutes(family, deadline, maxRecords)
    }
    #[cfg(target_os = "windows")]
    {
        crate::platform::windows::listRoutes(family, deadline, maxRecords)
    }
    #[cfg(target_os = "macos")]
    {
        crate::platform::macos::listRoutes(family, deadline, maxRecords)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = family;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Native route snapshot backend is unavailable for this OS",
        ))
    }
}
/// Sequential route and next-hop reads made under one caller budget. This is not an
/// atomic kernel snapshot; completion offsets expose the interval between the two reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct routeGraphSnapshot {
    pub routes: routeSnapshot,
    /// Unsupported providers or a later timeout/error leave route data available here.
    pub nextHops: Result<super::nexthops::nextHopSnapshot, snapshotFailure>,
    pub routesCompletedAfter: Duration,
    pub nextHopsStartedAfter: Option<Duration>,
    pub nextHopsCompletedAfter: Option<Duration>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct snapshotFailure {
    pub kind: io::ErrorKind,
    pub message: String,
}
impl From<io::Error> for snapshotFailure {
    fn from(error: io::Error) -> Self {
        Self {
            kind: error.kind(),
            message: error.to_string(),
        }
    }
}
impl routeGraphSnapshot {
    /// Resolves the native object reference on one route row. Returns `None` when that
    /// route has no object reference; this never flattens a route into a forwarding path.
    pub fn resolveRouteNextHops(
        &self,
        routeIndex: usize,
        maxObjects: usize,
    ) -> Result<Option<super::nexthops::nextHopResolution<'_>>, snapshotFailure> {
        let route = self
            .routes
            .records
            .get(routeIndex)
            .ok_or_else(|| snapshotFailure {
                kind: io::ErrorKind::InvalidInput,
                message: "Route index is outside the snapshot".to_owned(),
            })?;
        let Some(id) = route.nextHopId else {
            return Ok(None);
        };
        self.nextHops
            .as_ref()
            .map_err(Clone::clone)?
            .resolve(id, maxObjects)
            .map(Some)
            .map_err(Into::into)
    }
}
/// Reads one route family and then native next-hop objects within a shared time budget.
/// The reads are sequential and can race with network changes; offsets report their timing,
/// not a consistency guarantee. A next-hop failure preserves the completed route snapshot.
pub fn listRouteGraph(
    family: addressFamily,
    timeout: Duration,
    maxRoutes: usize,
    maxNextHops: usize,
) -> io::Result<routeGraphSnapshot> {
    validateRouteGraphInput(timeout, maxRoutes, maxNextHops)?;
    let started = Instant::now();
    let deadline = started.checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Route graph deadline is not representable",
        )
    })?;
    let routes = listRoutes(family, timeout, maxRoutes)?;
    let routesCompletedAfter = started.elapsed();
    let (nextHops, nextHopsStartedAfter, nextHopsCompletedAfter) = match remaining(deadline) {
        Ok(remaining) => {
            let nextHopsStartedAfter = started.elapsed();
            let nextHops =
                super::nexthops::listNextHopObjects(remaining, maxNextHops).map_err(Into::into);
            (
                nextHops,
                Some(nextHopsStartedAfter),
                Some(started.elapsed()),
            )
        }
        Err(error) => (Err(error.into()), None, None),
    };
    Ok(routeGraphSnapshot {
        routes,
        nextHops,
        routesCompletedAfter,
        nextHopsStartedAfter,
        nextHopsCompletedAfter,
    })
}

fn validateRouteGraphInput(
    timeout: Duration,
    maxRoutes: usize,
    maxNextHops: usize,
) -> io::Result<()> {
    if timeout.is_zero()
        || maxRoutes == 0
        || maxRoutes > 16384
        || maxNextHops == 0
        || maxNextHops > 16384
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Route graph needs a nonzero timeout and 1..=16384 route/object limits",
        ));
    }
    Ok(())
}

/// Route/next-hop graph plus native invalidation evidence collected around the snapshots.
/// An empty `changes` list does not prove an atomic or unchanged kernel view; native
/// notifications can coalesce or be lost. Use `resyncRequired` to discard cached state and reread.
#[cfg(feature = "topology")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct observedRouteGraph {
    pub graph: routeGraphSnapshot,
    pub routeEvidence: Result<routeGraphChangeEvidence, snapshotFailure>,
    /// Unsupported on providers without native next-hop object notifications.
    pub nextHopEvidence: Result<routeGraphChangeEvidence, snapshotFailure>,
}

/// Topology notifications received after the baseline drain and during graph collection.
#[cfg(feature = "topology")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct routeGraphChangeEvidence {
    pub changes: Vec<super::topology::topologyChange>,
    pub resyncRequired: bool,
}

#[cfg(feature = "topology")]
fn graphChangeEvidence(
    baseline: &super::topology::topologyBatch,
    current: super::topology::topologyBatch,
) -> routeGraphChangeEvidence {
    routeGraphChangeEvidence {
        changes: current.changes,
        resyncRequired: baseline.budgetExhausted
            || current.resyncRequired
            || current.budgetExhausted,
    }
}

#[cfg(feature = "topology")]
fn finishGraphChangeEvidence(
    watcher: &mut Result<super::topology::topologyWatcher, snapshotFailure>,
    baseline: Option<io::Result<super::topology::topologyBatch>>,
) -> Result<routeGraphChangeEvidence, snapshotFailure> {
    let watcher = watcher.as_mut().map_err(|error| error.clone())?;
    let baseline = baseline.ok_or_else(|| snapshotFailure {
        kind: io::ErrorKind::Other,
        message: "Topology baseline was not collected".to_owned(),
    })??;
    let current = watcher.readChanges(256).map_err(snapshotFailure::from)?;
    Ok(graphChangeEvidence(&baseline, current))
}

/// Reads the route/next-hop graph between native topology invalidation drains.
/// The watchers are subscribed before the baseline drain. Notifications after that drain
/// are returned as evidence; a loss/overflow requests a fresh snapshot. This cannot make
/// separate native dumps atomic, and silent notification loss remains provider-dependent.
#[cfg(feature = "topology")]
pub fn listObservedRouteGraph(
    family: addressFamily,
    timeout: Duration,
    maxRoutes: usize,
    maxNextHops: usize,
) -> io::Result<observedRouteGraph> {
    validateRouteGraphInput(timeout, maxRoutes, maxNextHops)?;
    let started = Instant::now();
    let deadline = started.checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Route graph deadline is not representable",
        )
    })?;
    let mut routeWatcher = super::topology::openTopologyWatcher().map_err(snapshotFailure::from);
    let routeBaseline = routeWatcher
        .as_mut()
        .ok()
        .map(|watcher| watcher.readChanges(256));
    let mut nextHopWatcher = super::topology::openNextHopWatcher().map_err(snapshotFailure::from);
    let nextHopBaseline = nextHopWatcher
        .as_mut()
        .ok()
        .map(|watcher| watcher.readChanges(256));
    let graph = listRouteGraph(family, remaining(deadline)?, maxRoutes, maxNextHops)?;
    Ok(observedRouteGraph {
        graph,
        routeEvidence: finishGraphChangeEvidence(&mut routeWatcher, routeBaseline),
        nextHopEvidence: finishGraphChangeEvidence(&mut nextHopWatcher, nextHopBaseline),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct routeLookup {
    pub provider: &'static str,
    pub destination: IpAddr,
    /// Native selected source and its reported scope, when supplied by the lookup.
    pub selectedSource: Option<routeGateway>,
    pub route: routeRecord,
}

/// Asks the native OS for a destination-only outbound route decision in the caller's context.
/// No packets are sent. Not a guarantee for sockets with marks, binding, ports or other selectors.
/// Native work can overrun the requested deadline; use a worker thread.
pub fn lookupRoute(destination: IpAddr, timeout: Duration) -> io::Result<routeLookup> {
    lookupRouteWithSelectors(destination, routeLookupSelectors::default(), timeout)
}
/// Asks for an outbound route constrained to a native nonzero interface index.
/// This is an interface selector, not an IPv6 address zone, socket bind, or reachability test.
/// Native indices are transient and local to the caller's network context.
/// Uses Linux RTA_OIF, Windows GetBestRoute2 InterfaceIndex, macOS RTF_IFSCOPE.
/// macOS indices must fit its native 16-bit route header. Native work can return late.
pub fn lookupRouteOnInterface(
    destination: IpAddr,
    interfaceIndex: u32,
    timeout: Duration,
) -> io::Result<routeLookup> {
    if interfaceIndex == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Route interface index must be nonzero",
        ));
    }
    lookupRouteWithSelectors(
        destination,
        routeLookupSelectors {
            interfaceIndex: Some(interfaceIndex),
            ..Default::default()
        },
        timeout,
    )
}
/// Outbound route lookup with an explicit native packet mark, including zero.
/// Linux uses RTA_MARK and the current effective UID; other OSes return Unsupported.
/// An optional nonzero interface is an additional selector. No packet or socket is changed.
/// Source, ports, protocol and other selectors remain unspecified; not a socket-route guarantee.
pub fn lookupRouteWithMark(
    destination: IpAddr,
    interfaceIndex: Option<u32>,
    packetMark: u32,
    timeout: Duration,
) -> io::Result<routeLookup> {
    if interfaceIndex == Some(0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Route interface index must be nonzero",
        ));
    }
    lookupRouteWithSelectors(
        destination,
        routeLookupSelectors {
            interfaceIndex,
            packetMark: Some(packetMark),
            ..Default::default()
        },
        timeout,
    )
}
/// Raw IP protocol and optional transport ports for native route lookup.
/// Port validity for the selected protocol follows the native kernel contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct routeFlowSelector {
    pub ipProtocol: u8,
    pub sourcePort: Option<u16>,
    pub destinationPort: Option<u16>,
}
/// Optional route-decision inputs; absent values preserve each OS's native lookup defaults.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct routeLookupSelectors {
    pub interfaceIndex: Option<u32>,
    pub sourceAddress: Option<IpAddr>,
    pub packetMark: Option<u32>,
    pub flow: Option<routeFlowSelector>,
    /// Linux forwarding lookup. Requires sourceAddress; None selects local outbound mode.
    pub ingressInterfaceIndex: Option<u32>,
}
/// Native lookup combining supported selectors, without binding a socket or sending data.
/// Linux supports all fields. Windows source lookup requires an explicit interface and rejects
/// packet marks/flow/ingress selectors. macOS rejects source/mark/flow/ingress selectors. Unsupported selectors are never ignored.
/// Source must exclude unspecified/multicast/global-broadcast addresses and match the destination family; further validity is checked
/// by the OS. Missing selectedSource in the reply is not filled from this request.
pub fn lookupRouteWithSelectors(
    destination: IpAddr,
    selectors: routeLookupSelectors,
    timeout: Duration,
) -> io::Result<routeLookup> {
    if selectors.interfaceIndex == Some(0)
        || selectors.ingressInterfaceIndex == Some(0)
        || (selectors.ingressInterfaceIndex.is_some() && selectors.sourceAddress.is_none())
        || selectors.sourceAddress.is_some_and(|source| {
            source.is_ipv4() != destination.is_ipv4()
                || source.is_unspecified()
                || source.is_multicast()
                || matches!(source, IpAddr::V4(value) if value.is_broadcast())
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid route lookup selectors",
        ));
    }
    if timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Route lookup needs a nonzero timeout",
        ));
    }
    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Route lookup deadline is not representable",
        )
    })?;
    remaining(deadline)?;
    #[cfg(not(target_os = "linux"))]
    if selectors.packetMark.is_some()
        || selectors.flow.is_some()
        || selectors.ingressInterfaceIndex.is_some()
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Packet-mark/flow/ingress route lookup unavailable on this OS",
        ));
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    if selectors.sourceAddress.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Source route lookup unavailable on this OS",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::lookupRoute(destination, selectors, deadline)
    }
    #[cfg(target_os = "windows")]
    {
        crate::platform::windows::lookupRoute(
            destination,
            selectors.interfaceIndex,
            selectors.sourceAddress,
            deadline,
        )
    }
    #[cfg(target_os = "macos")]
    {
        crate::platform::macos::lookupRoute(destination, selectors.interfaceIndex, deadline)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = (destination, selectors);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Native route lookup backend is unavailable for this OS",
        ))
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
pub(crate) fn checkPrefix(address: IpAddr, prefixLength: u8) -> io::Result<routePrefix> {
    if prefixLength > if address.is_ipv4() { 32 } else { 128 } {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Native route prefix exceeds address width",
        ));
    }
    Ok(routePrefix {
        address,
        prefixLength,
        scopeId: None,
    })
}

#[cfg(test)]
mod checks {
    use super::*;

    #[test]
    fn routeGraphRejectsInvalidLimitsBeforeNativeReads() {
        assert_eq!(
            listRouteGraph(addressFamily::ipv4, Duration::ZERO, 1, 1)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            listRouteGraph(addressFamily::ipv4, Duration::from_secs(1), 0, 1)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            listRouteGraph(addressFamily::ipv4, Duration::from_secs(1), 1, 16385)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn routeGraphRejectsUnknownRouteIndex() {
        let graph = routeGraphSnapshot {
            routes: routeSnapshot {
                provider: "fixture",
                family: addressFamily::ipv4,
                records: Vec::new(),
                truncated: false,
            },
            nextHops: Err(snapshotFailure {
                kind: io::ErrorKind::Unsupported,
                message: "fixture".to_owned(),
            }),
            routesCompletedAfter: Duration::ZERO,
            nextHopsStartedAfter: None,
            nextHopsCompletedAfter: None,
        };
        assert_eq!(
            graph.resolveRouteNextHops(0, 1).unwrap_err().kind,
            io::ErrorKind::InvalidInput
        );
    }

    #[cfg(feature = "topology")]
    #[test]
    fn graphChangeEvidencePreservesPostBaselineEventsAndLoss() {
        use super::super::topology::{
            topologyBatch, topologyChange, topologyChangeKind, topologyDomain,
        };
        let baseline = topologyBatch {
            changes: Vec::new(),
            resyncRequired: true,
            budgetExhausted: false,
        };
        let current = topologyBatch {
            changes: vec![topologyChange {
                domain: topologyDomain::route,
                kind: topologyChangeKind::changed,
            }],
            resyncRequired: false,
            budgetExhausted: false,
        };
        let evidence = graphChangeEvidence(&baseline, current);
        assert_eq!(evidence.changes.len(), 1);
        assert!(!evidence.resyncRequired);

        let incompleteBaseline = topologyBatch {
            changes: Vec::new(),
            resyncRequired: false,
            budgetExhausted: true,
        };
        let current = topologyBatch {
            changes: Vec::new(),
            resyncRequired: false,
            budgetExhausted: false,
        };
        assert!(graphChangeEvidence(&incompleteBaseline, current).resyncRequired);
    }
}
