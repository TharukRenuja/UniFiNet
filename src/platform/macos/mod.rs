#[cfg(feature = "systemDns")]
mod dns;
#[cfg(feature = "systemDns")]
mod model;
#[cfg(feature = "systemDns")]
pub(crate) use dns::getDnsConfiguration;
#[cfg(feature = "systemDns")]
pub(crate) use dns::getDnsServiceOrder;
#[cfg(feature = "socketInfo")]
mod descriptors;
#[cfg(feature = "socketInfo")]
pub(crate) use descriptors::listSocketDescriptors;

#[cfg(feature = "counterInfo")]
mod counters;
#[cfg(feature = "counterInfo")]
pub(crate) use counters::listInterfaceCounters;

#[cfg(feature = "processInfo")]
mod processes;
#[cfg(feature = "processInfo")]
pub(crate) use processes::{openProcess, pinnedProcess};

#[cfg(feature = "socketInfo")]
mod socket;
#[cfg(feature = "socketInfo")]
pub(crate) use socket::getProcessSocket;

#[cfg(feature = "neighborInfo")]
mod neighbors;
#[cfg(feature = "neighborInfo")]
pub(crate) use neighbors::listNeighbors;

#[cfg(feature = "routeInfo")]
mod routes;
#[cfg(feature = "routeInfo")]
pub(crate) use routes::{listRoutes, lookupRoute};

#[cfg(feature = "interfaces")]
pub(crate) mod addresses;

#[cfg(feature = "proxyInfo")]
mod proxies;
#[cfg(feature = "proxyInfo")]
pub(crate) use proxies::readProxyConfiguration;
#[cfg(feature = "proxyResolve")]
pub(crate) use proxies::resolveProxyForUri;

#[cfg(feature = "wifiInfo")]
pub(crate) mod wifi;

#[cfg(feature = "wifiAccess")]
pub(crate) mod access;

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

#[cfg(feature = "vpnInfo")]
pub(crate) mod vpn;

#[cfg(feature = "linkInfo")]
pub(crate) mod kinds;

#[cfg(feature = "tunnel")]
#[path = "tunnel-model.rs"]
mod tunnelModel;
#[cfg(feature = "tunnel")]
pub(crate) mod tunnels;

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

#[cfg(feature = "macosFilter")]
pub(crate) mod filter;

#[cfg(feature = "macosFilter")]
pub(crate) mod provider;

#[cfg(feature = "macosFilter")]
pub(crate) mod preferences;

#[cfg(feature = "macosFilter")]
pub(crate) mod extensions;

#[cfg(feature = "macosFilter")]
pub(crate) mod policy;

#[cfg(feature = "macosFilter")]
pub(crate) mod reports;

#[cfg(all(feature = "macosFilter", feature = "trafficObserve"))]
pub(crate) mod stream;

#[cfg(feature = "macosXpc")]
pub(crate) mod xpc;

#[cfg(feature = "queueControl")]
pub(crate) mod shaping;

#[cfg(feature = "policyKeychain")]
pub(crate) mod keychain;

#[cfg(feature = "topology")]
pub(crate) mod topology;

#[cfg(feature = "macosFilter")]
#[allow(non_upper_case_globals)]
static filterProviderMode: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
#[cfg(feature = "macosFilter")]
#[allow(non_snake_case)]
fn claimFilterProviderMode(mode: u8) -> std::io::Result<()> {
    filterProviderMode
        .compare_exchange(
            0,
            mode,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        )
        .map(|_| ())
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "A filter provider mode is already registered in this process",
            )
        })
}
#[cfg(feature = "macosFilter")]
#[allow(non_snake_case)]
fn claimSocketProviderMode() -> std::io::Result<()> {
    claimFilterProviderMode(1)
}
#[cfg(feature = "macosPacket")]
#[allow(non_snake_case)]
fn claimPacketProviderMode() -> std::io::Result<()> {
    claimFilterProviderMode(2)
}
#[cfg(feature = "macosPacket")]
#[path = "packet-provider.rs"]
pub(crate) mod packetProvider;

#[cfg(feature = "macosPacket")]
#[path = "packet-policy.rs"]
pub(crate) mod packetPolicy;

#[cfg(feature = "macosPacket")]
#[path = "packet-state.rs"]
pub(crate) mod packetState;

#[cfg(feature = "macosPacket")]
#[path = "packet-delay.rs"]
pub(crate) mod packetDelay;

#[cfg(feature = "macosVpn")]
pub(crate) mod personal;
