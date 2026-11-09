#[cfg(feature = "systemDns")]
mod dns;
#[cfg(feature = "systemDns")]
pub(crate) use dns::{
    getDnsConfiguration, getDnsLinkConfiguration, getNetworkManagerActiveDnsConfigurations,
    getNetworkManagerDnsConfiguration, readResolvConfConfiguration,
};
#[cfg(feature = "socketInfo")]
mod sockets;
#[cfg(feature = "socketInfo")]
pub(crate) use sockets::listSockets;
#[cfg(feature = "processInfo")]
mod processes;
#[cfg(feature = "processInfo")]
pub(crate) use processes::{openProcess, pinnedProcess};

#[cfg(feature = "socketInfo")]
mod descriptors;
#[cfg(feature = "socketInfo")]
pub(crate) use descriptors::{getProcessSocket, listSocketDescriptors};

#[cfg(any(
    feature = "interfaceControl",
    feature = "socketInfo",
    feature = "neighborInfo",
    feature = "routeInfo",
    feature = "counterInfo",
    feature = "linkInfo",
    feature = "queueInfo"
))]
mod netlink;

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

#[cfg(feature = "trafficObserve")]
pub(crate) mod observe;

#[cfg(feature = "trafficObserve")]
pub(crate) mod executions;

#[cfg(all(feature = "trafficObserve", feature = "processInfo"))]
pub(crate) mod bindings;

#[cfg(feature = "interfaces")]
pub(crate) mod addresses;

#[cfg(feature = "routeInfo")]
mod policy;
#[cfg(feature = "routeInfo")]
pub(crate) use policy::listRoutingRules;

#[cfg(feature = "routeInfo")]
mod nexthops;
#[cfg(feature = "routeInfo")]
pub(crate) use nexthops::{listNextHopBuckets, listNextHopObjects};

#[cfg(feature = "gnomeProxy")]
mod proxies;
#[cfg(feature = "gnomeProxy")]
pub(crate) use proxies::readGnomeProxyConfiguration;

#[cfg(feature = "proxyResolve")]
mod resolver;
#[cfg(feature = "proxyResolve")]
pub(crate) use resolver::{readProxyResolverType, resolveProxyForUri};

#[cfg(feature = "wifiInfo")]
pub(crate) mod wifi;

#[cfg(feature = "wifiScanAsync")]
pub(crate) mod scan;

#[cfg(feature = "interfaceControl")]
pub(crate) mod configure;

#[cfg(feature = "routeControl")]
pub(crate) mod changes;

#[cfg(feature = "addressControl")]
#[path = "address-changes.rs"]
pub(crate) mod addressChanges;

#[cfg(feature = "dnsControl")]
#[path = "dns-changes.rs"]
pub(crate) mod dnsChanges;

#[cfg(feature = "wifiControl")]
#[path = "wifi-changes.rs"]
pub(crate) mod wifiChanges;

#[cfg(feature = "wifiControl")]
#[path = "wifi-events.rs"]
mod wifiEvents;
#[cfg(feature = "wifiControl")]
#[path = "wifi-state.rs"]
pub(crate) mod wifiState;

#[cfg(feature = "wifiControl")]
#[path = "wifi-observer.rs"]
pub(crate) mod wifiObserver;

#[cfg(feature = "vpnInfo")]
pub(crate) mod vpn;

#[cfg(feature = "linkInfo")]
pub(crate) mod kinds;

#[cfg(feature = "tunnel")]
pub(crate) mod tunnels;

#[cfg(feature = "queueInfo")]
pub(crate) mod queues;

#[cfg(feature = "queueControl")]
#[path = "queue-changes.rs"]
pub(crate) mod queueChanges;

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

#[cfg(feature = "tcpConnections")]
pub(crate) use sockets::listTcpConnections;

#[cfg(feature = "processTcpInfo")]
pub(crate) use processSockets::listProcessTcpConnections;

#[cfg(feature = "policySecret")]
pub(crate) mod secret;

#[cfg(feature = "topology")]
pub(crate) mod topology;

#[cfg(feature = "routeControl")]
#[path = "rule-control.rs"]
pub(crate) mod ruleControl;

#[cfg(feature = "routeControl")]
pub(crate) mod reference;

#[cfg(feature = "routeControl")]
pub(crate) mod objects;

#[cfg(feature = "routeControl")]
pub(crate) mod groups;

#[cfg(feature = "actionAuth")]
pub(crate) mod authorization;

#[cfg(feature = "routeControl")]
pub(crate) mod multipath;
