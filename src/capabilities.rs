//! Build-time operation support. Compiled does not mean authorized, installed or runtime-verified.
#![allow(non_camel_case_types, non_snake_case)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum controlOperation {
    endpointBlock,
    endpointQuota,
    socketUidBlock,
    applicationPathBlock,
    interfaceTokenBucket,
    socketFlowShape,
    packetDevice,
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
    windowsAleConnections,
    originatingSocketUid,
    windowsPathIdentity,
    interfaceEgress,
    applicationSocket,
    ownedPacketDevice,
    unavailable,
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
        endpointQuota => (
            cfg!(feature = "firewall"),
            linux,
            nativeScope::networkNamespacePackets,
        ),
        socketUidBlock => (
            cfg!(feature = "firewall"),
            linux,
            nativeScope::originatingSocketUid,
        ),
        applicationPathBlock => (
            cfg!(feature = "firewall"),
            windows,
            nativeScope::windowsPathIdentity,
        ),
        interfaceTokenBucket => (
            cfg!(feature = "queueControl"),
            linux,
            nativeScope::interfaceEgress,
        ),
        socketFlowShape => (
            cfg!(feature = "queueControl"),
            windows,
            nativeScope::applicationSocket,
        ),
        packetDevice => (
            cfg!(feature = "tunnel"),
            linux || windows || mac,
            nativeScope::ownedPacketDevice,
        ),
    };
    compiledCapability {
        status: if !enabled {
            capabilityStatus::featureDisabled
        } else if !implemented {
            capabilityStatus::notImplemented
        } else {
            capabilityStatus::compiled
        },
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
