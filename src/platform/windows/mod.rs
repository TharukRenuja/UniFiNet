#[cfg(feature = "systemDns")]
mod dns;
#[cfg(feature = "systemDns")]
pub(crate) use dns::getDnsConfiguration;
#[cfg(feature = "socketInfo")]
mod model;
#[cfg(feature = "socketInfo")]
mod sockets;
#[cfg(feature = "socketInfo")]
pub(crate) use sockets::listSockets;
#[cfg(feature = "processInfo")]
mod processes;
#[cfg(feature = "processInfo")]
pub(crate) use processes::{openProcess, pinnedProcess};

#[cfg(feature = "neighborInfo")]
mod neighbors;
#[cfg(feature = "neighborInfo")]
pub(crate) use neighbors::listNeighbors;

#[cfg(feature = "routeInfo")]
mod routes;
#[cfg(feature = "routeInfo")]
pub(crate) use routes::{listRoutes, lookupRoute};

#[cfg(feature = "counterInfo")]
mod counters;
#[cfg(feature = "counterInfo")]
pub(crate) use counters::listInterfaceCounters;

#[cfg(feature = "firewall")]
pub(crate) mod firewall;

#[cfg(any(feature = "systemDns", feature = "interfaces"))]
mod adapters;
#[cfg(feature = "interfaces")]
pub(crate) mod addresses;

#[cfg(feature = "proxyInfo")]
mod proxies;
#[cfg(feature = "proxyInfo")]
pub(crate) use proxies::readProxyConfiguration;

#[cfg(feature = "wifiInfo")]
pub(crate) mod wifi;

#[cfg(feature = "wifiScanAsync")]
pub(crate) mod identity;

#[cfg(feature = "interfaceControl")]
pub(crate) mod configure;

#[cfg(feature = "routeControl")]
pub(crate) mod changes;

#[cfg(feature = "addressControl")]
#[path = "address-changes.rs"]
pub(crate) mod addressChanges;
#[cfg(any(feature = "routeControl", feature = "addressControl"))]
#[path = "native-address.rs"]
mod nativeAddress;

#[cfg(feature = "dnsControl")]
#[path = "dns-changes.rs"]
pub(crate) mod dnsChanges;

#[cfg(feature = "vpnInfo")]
pub(crate) mod vpn;

#[cfg(feature = "linkInfo")]
pub(crate) mod kinds;

#[cfg(feature = "tunnel")]
#[path = "tunnel-model.rs"]
mod tunnelModel;
#[cfg(feature = "tunnel")]
pub(crate) mod tunnels;

#[cfg(feature = "queueControl")]
pub(crate) mod shaping;

#[cfg(feature = "firewall")]
pub(crate) mod application;

#[cfg(feature = "processInfo")]
#[path = "process-list.rs"]
mod processList;
#[cfg(feature = "processInfo")]
pub(crate) use processList::listProcesses;

#[cfg(feature = "processSockets")]
#[path = "process-sockets.rs"]
mod processSockets;
#[cfg(feature = "processSockets")]
pub(crate) use processSockets::listProcessSockets;

#[cfg(feature = "tcpInfo")]
pub(crate) mod tcp;

#[cfg(feature = "trafficObserve")]
pub(crate) mod observe;

#[cfg(feature = "trafficObserve")]
pub(crate) mod trace;

#[cfg(feature = "trafficObserve")]
mod callbacks;
#[cfg(feature = "trafficObserve")]
pub(crate) mod consumer;

#[cfg(feature = "trafficObserve")]
pub(crate) mod window;

#[cfg(feature = "trafficObserve")]
pub(crate) mod stream;

#[cfg(feature = "policyStore")]
#[path = "policy-file.rs"]
pub(crate) mod policyFile;

#[cfg(feature = "topology")]
pub(crate) mod topology;

#[cfg(feature = "windowsPacket")]
pub(crate) mod divert;

#[cfg(feature = "windowsPacket")]
#[path = "divert-model.rs"]
pub(crate) mod divertModel;

#[cfg(feature = "proxyResolve")]
pub(crate) use proxies::{resolvePac, resolveSystemProxy};
