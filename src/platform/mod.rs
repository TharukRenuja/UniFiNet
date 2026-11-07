//! Private native backends; public operations live in responsibility-based modules.
#[cfg(all(
    any(
        feature = "actionAuth",
        feature = "topology",
        feature = "tcpInfo",
        feature = "tunnel",
        feature = "interfaceControl",
        feature = "interfaces",
        feature = "systemDns",
        feature = "dnsControl",
        feature = "socketInfo",
        feature = "processInfo",
        feature = "neighborInfo",
        feature = "routeInfo",
        feature = "counterInfo",
        feature = "queueInfo",
        feature = "linkInfo",
        feature = "firewall",
        feature = "trafficObserve",
        feature = "gnomeProxy",
        feature = "proxyResolve",
        feature = "wifiInfo",
        feature = "vpnInfo"
    ),
    target_os = "linux"
))]
pub(crate) mod linux;
#[cfg(all(
    any(
        feature = "policyKeychain",
        feature = "macosFilter",
        feature = "queueControl",
        feature = "macosXpc",
        feature = "tcpInfo",
        feature = "tunnel",
        feature = "interfaceControl",
        feature = "dnsControl",
        feature = "dnsControl",
        feature = "interfaces",
        feature = "systemDns",
        feature = "socketInfo",
        feature = "counterInfo",
        feature = "linkInfo",
        feature = "processInfo",
        feature = "neighborInfo",
        feature = "routeInfo",
        feature = "proxyInfo",
        feature = "wifiInfo",
        feature = "vpnInfo",
        feature = "topology"
    ),
    target_os = "macos"
))]
pub(crate) mod macos;
#[cfg(all(test, feature = "systemDns", not(target_os = "macos")))]
#[path = "macos/model.rs"]
mod macosDnsModel;
#[cfg(all(
    any(
        feature = "topology",
        feature = "tcpInfo",
        feature = "tunnel",
        feature = "interfaceControl",
        feature = "dnsControl",
        feature = "interfaces",
        feature = "systemDns",
        feature = "socketInfo",
        feature = "processInfo",
        feature = "neighborInfo",
        feature = "routeInfo",
        feature = "counterInfo",
        feature = "linkInfo",
        feature = "firewall",
        feature = "proxyInfo",
        feature = "wifiInfo",
        feature = "vpnInfo",
        feature = "trafficObserve"
    ),
    target_os = "windows"
))]
pub(crate) mod windows;
#[cfg(all(test, feature = "socketInfo", not(target_os = "windows")))]
#[path = "windows/model.rs"]
mod windowsSocketModel;

#[cfg(all(test, feature = "socketInfo", not(target_os = "macos")))]
#[path = "macos/descriptors.rs"]
mod macosDescriptorModel;

#[cfg(all(test, feature = "neighborInfo", not(target_os = "windows")))]
#[path = "windows/neighbors.rs"]
mod windowsNeighborModel;

#[cfg(all(test, feature = "routeInfo", not(target_os = "windows")))]
#[path = "windows/routes.rs"]
mod windowsRouteModel;

#[cfg(all(test, feature = "counterInfo", not(target_os = "macos")))]
#[path = "macos/counters.rs"]
mod macosCounterModel;
#[cfg(all(test, feature = "counterInfo", not(target_os = "windows")))]
#[path = "windows/counters.rs"]
mod windowsCounterModel;

#[cfg(all(test, feature = "processInfo", not(target_os = "macos")))]
#[path = "macos/processes.rs"]
mod macosProcessModel;

#[cfg(all(test, feature = "socketInfo", not(target_os = "macos")))]
#[path = "macos/socket.rs"]
mod macosSocketModel;

#[cfg(all(test, feature = "neighborInfo", not(target_os = "macos")))]
#[path = "macos/neighbors.rs"]
mod macosNeighborModel;
#[cfg(all(
    any(target_os = "macos", test),
    any(
        feature = "counterInfo",
        feature = "neighborInfo",
        feature = "routeInfo",
        feature = "topology",
        all(target_os = "macos", feature = "linkInfo")
    )
))]
#[path = "macos/routing.rs"]
mod macosRouting;
#[cfg(all(
    any(target_os = "macos", test),
    any(
        feature = "interfaces",
        feature = "socketInfo",
        feature = "neighborInfo",
        feature = "routeInfo"
    )
))]
#[path = "macos/scope.rs"]
mod macosScope;

#[cfg(all(test, feature = "routeInfo", not(target_os = "macos")))]
#[path = "macos/routes.rs"]
mod macosRouteModel;

#[cfg(all(test, feature = "topology", not(target_os = "macos")))]
#[path = "macos/topology.rs"]
mod macosTopologyModel;

#[cfg(all(
    feature = "capture",
    any(target_os = "linux", target_os = "windows", target_os = "macos")
))]
pub(crate) mod capture;

#[cfg(all(feature = "interfaces", any(target_os = "linux", target_os = "macos")))]
mod addresses;
#[cfg(all(test, feature = "interfaces", not(target_os = "macos")))]
#[path = "macos/addresses.rs"]
mod macosAddressModel;

#[cfg(feature = "localIpc")]
pub(crate) mod local;

#[cfg(all(test, feature = "proxyInfo", not(windows)))]
#[path = "windows/proxies.rs"]
mod windowsProxyChecks;

#[cfg(all(test, feature = "wifiInfo", not(windows)))]
#[path = "windows/wifi.rs"]
mod windowsWifiChecks;

#[cfg(all(test, feature = "wifiInfo", not(target_os = "macos")))]
#[path = "macos/wifi.rs"]
mod macosWifiChecks;

#[cfg(all(test, feature = "wifiAccess", not(target_os = "macos")))]
#[path = "macos/access.rs"]
mod macosAccessChecks;

#[cfg(all(test, feature = "wifiScanAsync", not(windows)))]
#[path = "windows/identity.rs"]
mod windowsIdentityChecks;

#[cfg(all(test, feature = "routeControl", not(target_os = "macos")))]
#[path = "macos/changes.rs"]
mod macosChangeChecks;

#[cfg(all(test, feature = "addressControl", not(target_os = "macos")))]
#[path = "macos/address-changes.rs"]
mod macosAddressChangeChecks;

#[cfg(all(test, feature = "vpnInfo", not(windows)))]
#[path = "windows/vpn.rs"]
mod windowsRasChecks;

#[cfg(all(test, feature = "vpnInfo", not(target_os = "macos")))]
#[path = "macos/vpn.rs"]
mod macosVpnChecks;

#[cfg(all(test, feature = "linkInfo", not(windows)))]
#[path = "windows/kinds.rs"]
mod windowsKindChecks;

#[cfg(all(test, feature = "tunnel", not(target_os = "macos")))]
#[path = "macos/tunnel-model.rs"]
mod macosTunnelChecks;

#[cfg(all(test, feature = "tunnel", not(windows)))]
#[path = "windows/tunnel-model.rs"]
mod windowsTunnelChecks;

#[cfg(all(feature = "tunnel", any(target_os = "linux", target_os = "macos")))]
#[path = "packet-wait.rs"]
mod packetWait;

#[cfg(feature = "tcpInfo")]
mod tcp;

#[cfg(all(test, feature = "macosFilter", not(target_os = "macos")))]
#[path = "macos/filter.rs"]
mod macosFilterChecks;

#[cfg(all(test, feature = "trafficObserve", not(windows)))]
#[path = "windows/observe.rs"]
mod windowsObserveChecks;

#[cfg(all(test, feature = "trafficObserve", not(windows)))]
#[path = "windows/callbacks.rs"]
mod windowsCallbackChecks;

#[cfg(all(test, feature = "trafficObserve", not(windows)))]
#[path = "windows/window.rs"]
mod windowsWindowChecks;

#[cfg(all(test, feature = "processSockets", not(target_os = "macos")))]
#[path = "macos/process-sockets.rs"]
mod macosProcessSocketChecks;

#[cfg(all(test, feature = "macosFilter", not(target_os = "macos")))]
#[path = "macos/provider.rs"]
mod macosProviderChecks;

#[cfg(all(test, feature = "macosFilter", not(target_os = "macos")))]
#[path = "macos/extensions.rs"]
mod macosExtensionChecks;

#[cfg(all(
    test,
    feature = "trafficObserve",
    feature = "macosFilter",
    not(target_os = "macos")
))]
#[path = "macos/stream.rs"]
mod macosStreamChecks;

#[cfg(all(feature = "policyStore", any(target_os = "linux", target_os = "macos")))]
#[path = "policy-file.rs"]
pub(crate) mod policyFile;

#[cfg(all(feature = "policyKeys", target_os = "windows"))]
#[path = "policy-key.rs"]
pub(crate) mod policyKey;

#[cfg(all(test, feature = "queueControl", not(target_os = "macos"), unix))]
#[path = "macos/shaping.rs"]
mod macosShapingModel;

#[cfg(all(test, feature = "topology", not(windows)))]
#[path = "windows/topology.rs"]
mod windowsTopologyModel;

#[cfg(all(test, feature = "macosPacket", not(target_os = "macos")))]
#[path = "macos/packet-state.rs"]
mod macosPacketState;

#[cfg(all(test, feature = "windowsPacket", not(windows)))]
#[path = "windows/divert-model.rs"]
mod divertModelChecks;

#[cfg(all(test, feature = "macosVpn", not(target_os = "macos")))]
#[path = "macos/personal.rs"]
mod personalChecks;

#[cfg(all(
    target_os = "macos",
    any(feature = "policyStore", feature = "localIpc")
))]
#[path = "macos-privacy.rs"]
pub(crate) mod macosPrivacy;
