//! OS network inspection and explicitly requested management operations.
pub mod dns;
#[cfg(feature = "interfaces")]
pub mod interfaces;
#[cfg(feature = "inventory")]
pub mod inventory;
#[cfg(feature = "processInfo")]
pub mod processes;
#[cfg(feature = "socketInfo")]
pub mod sockets;

#[cfg(any(
    all(feature = "policySecret", target_os = "linux"),
    all(feature = "localIpc", unix),
    feature = "tcpInfo",
    feature = "processInfo",
    feature = "interfaceControl",
    feature = "wifiControl",
    feature = "vpnInfo",
    feature = "dnsControl",
    feature = "socketInfo",
    feature = "neighborInfo",
    feature = "routeInfo",
    feature = "counterInfo",
    all(feature = "queueInfo", target_os = "linux"),
    feature = "linkInfo",
    feature = "proxyInfo",
    feature = "wifiInfo"
))]
pub(crate) mod timeout;

/// IP family shared by native inspection queries.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum addressFamily {
    ipv4,
    ipv6,
}
#[cfg(feature = "neighborInfo")]
pub mod neighbors;

#[cfg(feature = "routeInfo")]
pub mod routes;

#[cfg(feature = "counterInfo")]
pub mod counters;

/// Transport shared by socket inspection and endpoint firewall selectors.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum socketProtocol {
    tcp,
    udp,
}

#[allow(non_camel_case_types, non_snake_case)]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct socketEndpoint {
    pub address: std::net::IpAddr,
    pub port: u16,
    /// None means native per-endpoint scope was not reported.
    pub scopeId: Option<u32>,
}

#[cfg(feature = "routeInfo")]
pub mod policy;

#[cfg(feature = "routeInfo")]
pub mod nexthops;

#[cfg(feature = "proxyInfo")]
pub mod proxies;

#[cfg(feature = "wifiInfo")]
pub mod wifi;

#[cfg(feature = "vpnInfo")]
pub mod vpn;

#[cfg(feature = "linkInfo")]
pub mod links;

#[cfg(feature = "queueInfo")]
pub mod queues;

#[cfg(feature = "tcpInfo")]
pub mod tcp;

#[cfg(feature = "processSockets")]
mod scan;

#[cfg(feature = "topology")]
pub mod topology;
