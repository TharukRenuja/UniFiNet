//! Build-time operation support. Compiled does not mean authorized, installed or runtime-verified.
#![allow(non_camel_case_types, non_snake_case)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum controlOperation {
    endpointBlock,
    inboundBlock,
    endpointQuota,
    socketUidBlock,
    socketCgroupBlock,
    applicationPathBlock,
    interfaceTokenBucket,
    interfaceFairQueue,
    interfaceFifoQueue,
    interfacePriorityQueue,
    interfaceNetemQueue,
    socketFlowShape,
    packetDevice,
    /// Guarded lease receiver; compiled support does not supply durable authority.
    reservedLease,
    packetDriverQuota,
    vpnDeactivation,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum capabilityStatus {
    featureDisabled,
    notImplemented,
    compiled,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum nativeScope {
    networkNamespacePackets,
    networkNamespaceInputPackets,
    windowsAleReceiveAccept,
    windowsAleConnections,
    originatingSocketUid,
    socketCgroupAncestor,
    windowsPathIdentity,
    interfaceEgress,
    applicationSocket,
    ownedPacketDevice,
    unavailable,
    windowsNetworkPackets,
    networkManagerActiveConnection,
    windowsRasConnection,
    macosPppService,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct compiledCapability {
    pub status: capabilityStatus,
    pub scope: nativeScope,
}
/// Pure compile-time metadata;never loads DLLs,opens devices,starts services or prompts.
/// Hosts must separately authorize/probe each actual operation and handle native errors.
/// Scope differences remain explicit;this is not a universal policy translation guarantee.
pub fn getCompiledCapability(operation: controlOperation) -> compiledCapability {
    use controlOperation::*;
    let linux = cfg!(target_os = "linux");
    let windows = cfg!(windows);
    let mac = cfg!(target_os = "macos");
    let (enabled, implemented, scope) = match operation {
        endpointBlock => (
            cfg!(feature = "firewall"),
            linux || windows,
            if linux {
                nativeScope::networkNamespacePackets
            } else if windows {
                nativeScope::windowsAleConnections
            } else {
                nativeScope::unavailable
            },
        ),
        inboundBlock => (
            cfg!(feature = "firewall"),
            linux || windows,
            if linux {
                nativeScope::networkNamespaceInputPackets
            } else if windows {
                nativeScope::windowsAleReceiveAccept
            } else {
                nativeScope::unavailable
            },
        ),
        endpointQuota | reservedLease => (
            cfg!(feature = "firewall"),
            linux,
            nativeScope::networkNamespacePackets,
        ),
        socketUidBlock => (
            cfg!(feature = "firewall"),
            linux,
            nativeScope::originatingSocketUid,
        ),
        socketCgroupBlock => (
            cfg!(feature = "firewall"),
            linux,
            nativeScope::socketCgroupAncestor,
        ),
        applicationPathBlock => (
            cfg!(feature = "firewall"),
            windows,
            nativeScope::windowsPathIdentity,
        ),
        interfaceTokenBucket
        | interfaceFairQueue
        | interfaceFifoQueue
        | interfacePriorityQueue
        | interfaceNetemQueue => (
            cfg!(feature = "queueControl"),
            linux,
            nativeScope::interfaceEgress,
        ),
        socketFlowShape => (
            cfg!(feature = "queueControl"),
            windows,
            nativeScope::applicationSocket,
        ),
        vpnDeactivation => (
            cfg!(feature = "vpnControl"),
            linux || windows || mac,
            if windows {
                nativeScope::windowsRasConnection
            } else if mac {
                nativeScope::macosPppService
            } else {
                nativeScope::networkManagerActiveConnection
            },
        ),
        packetDriverQuota => (
            cfg!(feature = "windowsPacket"),
            windows,
            nativeScope::windowsNetworkPackets,
        ),
        packetDevice => (
            cfg!(feature = "tunnel"),
            linux || windows || mac,
            nativeScope::ownedPacketDevice,
        ),
    };
    compiledCapability {
        status: classify(enabled, implemented),
        scope: if implemented {
            scope
        } else {
            nativeScope::unavailable
        },
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn featureAndScopeRemainSeparate() {
        let quota = getCompiledCapability(controlOperation::endpointQuota);
        assert_eq!(
            quota.status,
            if !cfg!(feature = "firewall") {
                capabilityStatus::featureDisabled
            } else if cfg!(target_os = "linux") {
                capabilityStatus::compiled
            } else {
                capabilityStatus::notImplemented
            }
        );
        assert_eq!(
            quota.scope,
            if cfg!(target_os = "linux") {
                nativeScope::networkNamespacePackets
            } else {
                nativeScope::unavailable
            }
        );
        let lease = getCompiledCapability(controlOperation::reservedLease);
        assert_eq!(lease, quota);
        let app = getCompiledCapability(controlOperation::applicationPathBlock);
        assert_eq!(
            app.scope,
            if cfg!(windows) {
                nativeScope::windowsPathIdentity
            } else {
                nativeScope::unavailable
            }
        );
    }
}

/// Read-only operations with distinct native acquisition models.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum inspectionOperation {
    tcpStreamInfo,
    socketPathMtu,
    tcpConnectionInfo,
    processTcpConnectionInfo,
    processInventory,
    processImageReference,
    dnsLinkConfiguration,
    processSockets,
    socketTables,
    socketDescriptors,
    processSocketDetails,
    routeLookup,
    markedRouteLookup,
    sourceRouteLookup,
    transportRouteLookup,
    forwardedRouteLookup,
    policyRules,
    nextHopObjects,
    queueDisciplines,
    interfaceCounters,
    interfaceKinds,
    trafficObservation,
    executionObservation,
    processExecutionObservation,
    remoteTrafficObservation,
    topologyNotifications,
}
/// Protocol integrations; availability does not imply equivalent protocol coverage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum protocolOperation {
    framedStream,
    duplexFraming,
    tcp,
    udp,
    asyncTcpUdp,
    icmpProbe,
    localIpc,
    macosXpcSetup,
    macosReportClient,
    macosReportServer,
    localUserAdmission,
    windowsLocalServer,
    tls,
    http,
    websocket,
    asyncWebsocket,
    quic,
    http3,
    dns,
    dnsTls,
    dnsHttps,
    dnsQuic,
    mqtt,
    mqtt5,
    mqttTls,
    smtp,
    imap,
    ssh,
    sftp,
    ftps,
}
fn classify(enabled: bool, implemented: bool) -> capabilityStatus {
    if !enabled {
        capabilityStatus::featureDisabled
    } else if !implemented {
        capabilityStatus::notImplemented
    } else {
        capabilityStatus::compiled
    }
}
/// Pure build metadata only. Provider/identity/completeness semantics remain in query results.
/// In particular, process-scoped socket inspection is not a global native socket table.
pub fn getCompiledInspection(operation: inspectionOperation) -> capabilityStatus {
    let linux = cfg!(target_os = "linux");
    let windows = cfg!(target_os = "windows");
    let mac = cfg!(target_os = "macos");
    let desktop = linux || windows || mac;
    use inspectionOperation::*;
    let (enabled, implemented) = match operation {
        tcpStreamInfo => (cfg!(feature = "tcpInfo"), desktop),
        socketPathMtu => (cfg!(feature = "tcpInfo"), desktop),
        tcpConnectionInfo => (cfg!(feature = "tcpConnections"), linux),
        processTcpConnectionInfo => (cfg!(feature = "processTcpInfo"), linux),
        processInventory => (cfg!(feature = "processInfo"), desktop),
        processImageReference => (cfg!(feature = "processInfo"), linux),
        dnsLinkConfiguration => (cfg!(feature = "systemDns"), linux),
        processSockets => (cfg!(feature = "processSockets"), desktop),
        socketTables => (cfg!(feature = "socketInfo"), linux || windows),
        socketDescriptors | processSocketDetails => (cfg!(feature = "socketInfo"), linux || mac),
        routeLookup => (cfg!(feature = "routeInfo"), desktop),
        markedRouteLookup => (cfg!(feature = "routeInfo"), linux),
        sourceRouteLookup => (cfg!(feature = "routeInfo"), linux || windows),
        transportRouteLookup | forwardedRouteLookup => (cfg!(feature = "routeInfo"), linux),
        topologyNotifications => (cfg!(feature = "topology"), desktop),
        policyRules | nextHopObjects => (cfg!(feature = "routeInfo"), linux),
        queueDisciplines => (cfg!(feature = "queueInfo"), linux),
        interfaceCounters => (cfg!(feature = "counterInfo"), desktop),
        interfaceKinds => (cfg!(feature = "linkInfo"), desktop),
        remoteTrafficObservation => (
            cfg!(all(
                feature = "trafficObserve",
                feature = "macosFilter",
                feature = "macosXpc"
            )),
            mac,
        ),
        trafficObservation => (
            cfg!(feature = "trafficObserve"),
            linux || windows || (mac && cfg!(feature = "macosFilter")),
        ),
        executionObservation => (cfg!(feature = "trafficObserve"), linux),
        processExecutionObservation => (
            cfg!(all(feature = "trafficObserve", feature = "processInfo")),
            linux,
        ),
    };
    classify(enabled, implemented)
}
/// Describes compiled entry points on the three desktop targets, without opening connections,
/// loading trust stores, allocating a runtime, authenticating or changing configuration.
/// Native errors, caller-selected TLS/trust and partial protocol support still apply.
pub fn getCompiledProtocol(operation: protocolOperation) -> capabilityStatus {
    use protocolOperation::*;
    let enabled = match operation {
        framedStream => cfg!(feature = "framing"),
        duplexFraming => cfg!(feature = "framingDuplex"),
        tcp | udp => true,
        asyncTcpUdp => cfg!(feature = "transportAsync"),
        icmpProbe => cfg!(feature = "icmp"),
        macosXpcSetup => cfg!(feature = "macosXpc"),
        macosReportClient | macosReportServer => {
            cfg!(all(feature = "macosXpc", feature = "macosFilter"))
        }
        localIpc | localUserAdmission | windowsLocalServer => cfg!(feature = "localIpc"),
        tls => cfg!(feature = "tls"),
        http => cfg!(feature = "http"),
        websocket => cfg!(feature = "websocket"),
        asyncWebsocket => cfg!(feature = "websocketAsync"),
        quic => cfg!(feature = "quic"),
        http3 => cfg!(feature = "http3"),
        dns => cfg!(feature = "dns"),
        dnsTls => cfg!(feature = "dnsTls"),
        dnsHttps => cfg!(feature = "dnsHttps"),
        dnsQuic => cfg!(feature = "dnsQuic"),
        mqtt | mqtt5 => cfg!(feature = "mqtt"),
        mqttTls => cfg!(feature = "mqttTls"),
        smtp => cfg!(feature = "smtp"),
        imap => cfg!(feature = "imap"),
        ssh => cfg!(feature = "ssh"),
        sftp => cfg!(feature = "sftp"),
        ftps => cfg!(feature = "ftps"),
    };
    let desktop = cfg!(any(
        target_os = "linux",
        target_os = "windows",
        target_os = "macos"
    ));
    let implemented = match operation {
        macosXpcSetup | macosReportClient | macosReportServer => cfg!(target_os = "macos"),
        localUserAdmission => desktop && cfg!(unix),
        windowsLocalServer => cfg!(target_os = "windows"),
        _ => desktop,
    };
    classify(enabled, implemented)
}
#[cfg(test)]
mod discoveryChecks {
    use super::*;
    #[test]
    fn unavailableFeatureAndUnavailableBackendAreDistinct() {
        assert_eq!(classify(false, false), capabilityStatus::featureDisabled);
        assert_eq!(classify(false, true), capabilityStatus::featureDisabled);
        assert_eq!(classify(true, false), capabilityStatus::notImplemented);
        assert_eq!(classify(true, true), capabilityStatus::compiled);
    }
    #[test]
    fn xpcDiscoverySeparatesSetupAndOwnedClientFeatures() {
        assert_eq!(
            getCompiledProtocol(protocolOperation::macosXpcSetup),
            classify(cfg!(feature = "macosXpc"), cfg!(target_os = "macos"))
        );
        assert_eq!(
            getCompiledProtocol(protocolOperation::macosReportServer),
            getCompiledProtocol(protocolOperation::macosReportClient)
        );
        assert_eq!(
            getCompiledProtocol(protocolOperation::macosReportClient),
            classify(
                cfg!(all(feature = "macosXpc", feature = "macosFilter")),
                cfg!(target_os = "macos")
            )
        );
    }
    #[test]
    fn remoteTrafficDiscoveryRequiresTheWholeAdapter() {
        assert_eq!(
            getCompiledInspection(inspectionOperation::remoteTrafficObservation),
            classify(
                cfg!(all(
                    feature = "trafficObserve",
                    feature = "macosFilter",
                    feature = "macosXpc"
                )),
                cfg!(target_os = "macos")
            )
        );
    }
    #[test]
    fn trafficDiscoveryDoesNotClaimUnimplementedProviders() {
        assert_eq!(
            getCompiledInspection(inspectionOperation::processExecutionObservation),
            classify(
                cfg!(all(feature = "trafficObserve", feature = "processInfo")),
                cfg!(target_os = "linux")
            )
        );
        assert_eq!(
            getCompiledInspection(inspectionOperation::executionObservation),
            classify(cfg!(feature = "trafficObserve"), cfg!(target_os = "linux"))
        );
        let expected = if !cfg!(feature = "trafficObserve") {
            capabilityStatus::featureDisabled
        } else if cfg!(any(
            target_os = "linux",
            windows,
            all(target_os = "macos", feature = "macosFilter")
        )) {
            capabilityStatus::compiled
        } else {
            capabilityStatus::notImplemented
        };
        assert_eq!(
            getCompiledInspection(inspectionOperation::trafficObservation),
            expected
        );
    }
    #[test]
    fn icmpDiscoveryDoesNotRequireOpeningNativeSockets() {
        assert_eq!(
            getCompiledProtocol(protocolOperation::icmpProbe),
            classify(
                cfg!(feature = "icmp"),
                cfg!(any(
                    target_os = "linux",
                    target_os = "windows",
                    target_os = "macos"
                ))
            )
        );
    }
    #[test]
    fn windowsServerDiscoveryRetainsPlatformAndFeatureLimits() {
        assert_eq!(
            getCompiledProtocol(protocolOperation::windowsLocalServer),
            classify(cfg!(feature = "localIpc"), cfg!(target_os = "windows"))
        );
    }
    #[test]
    fn processSocketDiscoveryDoesNotClaimGlobalMacTables() {
        if cfg!(target_os = "macos") && cfg!(feature = "processSockets") {
            assert_eq!(
                getCompiledInspection(inspectionOperation::processSockets),
                capabilityStatus::compiled
            );
            assert_eq!(
                getCompiledInspection(inspectionOperation::socketTables),
                capabilityStatus::notImplemented
            );
        }
        if cfg!(any(
            target_os = "linux",
            target_os = "windows",
            target_os = "macos"
        )) {
            assert_eq!(
                getCompiledProtocol(protocolOperation::tcp),
                capabilityStatus::compiled
            );
            assert_eq!(
                getCompiledProtocol(protocolOperation::udp),
                capabilityStatus::compiled
            );
        }
        if cfg!(feature = "localIpc") && cfg!(windows) {
            assert_eq!(
                getCompiledProtocol(protocolOperation::localUserAdmission),
                capabilityStatus::notImplemented
            );
        }
        if !cfg!(feature = "mqtt") {
            assert_eq!(
                getCompiledProtocol(protocolOperation::mqtt5),
                capabilityStatus::featureDisabled
            );
        }
    }
}

#[cfg(test)]
mod cgroupChecks {
    use super::*;
    #[test]
    fn socketCgroupDiscoveryKeepsNativeScopeAndFeatureSeparate() {
        let capability = getCompiledCapability(controlOperation::socketCgroupBlock);
        assert_eq!(
            capability.status,
            classify(cfg!(feature = "firewall"), cfg!(target_os = "linux"))
        );
        assert_eq!(
            capability.scope,
            if cfg!(target_os = "linux") {
                nativeScope::socketCgroupAncestor
            } else {
                nativeScope::unavailable
            }
        );
    }
}

#[cfg(test)]
mod inboundDiscoveryChecks {
    use super::*;
    #[test]
    fn inboundScopeAndFeatureRemainExplicit() {
        let result = getCompiledCapability(controlOperation::inboundBlock);
        assert_eq!(
            result.status,
            classify(
                cfg!(feature = "firewall"),
                cfg!(any(target_os = "linux", windows))
            )
        );
        if result.status == capabilityStatus::compiled {
            assert_eq!(
                result.scope,
                if cfg!(target_os = "linux") {
                    nativeScope::networkNamespaceInputPackets
                } else {
                    nativeScope::windowsAleReceiveAccept
                }
            );
        }
    }
}

#[cfg(test)]
mod addedOperationChecks {
    use super::*;
    #[test]
    fn newNativeOperationsPreserveFeatureAndPlatformBoundaries() {
        let fair = getCompiledCapability(controlOperation::interfaceFairQueue);
        assert_eq!(
            fair,
            getCompiledCapability(controlOperation::interfaceTokenBucket)
        );
        assert_eq!(
            fair,
            getCompiledCapability(controlOperation::interfaceFifoQueue)
        );
        assert_eq!(
            getCompiledInspection(inspectionOperation::processImageReference),
            classify(cfg!(feature = "processInfo"), cfg!(target_os = "linux"))
        );
        assert_eq!(
            getCompiledInspection(inspectionOperation::dnsLinkConfiguration),
            classify(cfg!(feature = "systemDns"), cfg!(target_os = "linux"))
        );
    }
}
