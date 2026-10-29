//! macOS NetworkExtension metadata bridge. No provider registration or native installation.
#![allow(non_snake_case)]
use crate::{
    control::flows::{flowDecision, flowDirection},
    system::socketProtocol,
};
use std::net::{IpAddr, SocketAddr};
fn direction(value: isize) -> Option<flowDirection> {
    match value {
        1 => Some(flowDirection::inbound),
        2 => Some(flowDirection::outbound),
        _ => None,
    }
}
fn protocol(socketType: i32, value: i32) -> Option<socketProtocol> {
    match (socketType, value) {
        (1, 6) => Some(socketProtocol::tcp),
        (2, 17) => Some(socketProtocol::udp),
        _ => None,
    }
}
fn destination(family: i32, host: &str, port: &str) -> Option<SocketAddr> {
    if host.len() > 255
        || port.is_empty()
        || port.len() > 5
        || !port.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let address: IpAddr = host.parse().ok()?;
    if !matches!((family, address), (2, IpAddr::V4(_)) | (30, IpAddr::V6(_))) {
        return None;
    }
    Some(SocketAddr::new(address, port.parse().ok()?))
}
fn definiteVerdict(decision: flowDecision) -> Option<bool> {
    match decision {
        flowDecision::allow => Some(true),
        flowDecision::block { .. } => Some(false),
        _ => None,
    }
}
#[cfg(target_os = "macos")]
pub(crate) fn boundedString(value: &objc2_foundation::NSString, maxUnits: usize) -> Option<String> {
    (value.length() <= maxUnits).then(|| value.to_string())
}
#[cfg(target_os = "macos")]
pub(crate) fn evaluate(
    policy: &crate::control::flows::flowPolicy,
    flow: &objc2_network_extension::NEFilterFlow,
) -> crate::control::flows::flowPolicyResult {
    use objc2_network_extension::NEFilterSocketFlow;
    // The borrowed native callback object and retained endpoint/string getters anchor lifetime.
    let nativeDirection = direction(unsafe { flow.direction() }.0);
    let Some(socket) = flow.downcast_ref::<NEFilterSocketFlow>() else {
        return policy.evaluate(nativeDirection, None, None);
    };
    let nativeProtocol = protocol(unsafe { socket.socketType() }, unsafe {
        socket.socketProtocol()
    });
    let nativeDestination = endpoint(socket, false);
    policy.evaluate(nativeDirection, nativeDestination, nativeProtocol)
}
#[cfg(target_os = "macos")]
pub(crate) fn evaluateInbound(
    policy: &crate::control::flows::flowPolicy,
    flow: &objc2_network_extension::NEFilterFlow,
) -> crate::control::flows::flowPolicyResult {
    use crate::control::flows::{flowDecision, flowDirection, flowPolicyResult};
    use objc2_network_extension::NEFilterSocketFlow;
    match direction(unsafe { flow.direction() }.0) {
        Some(flowDirection::outbound) => {
            return flowPolicyResult {
                revision: policy.revision(),
                decision: flowDecision::outOfScope,
            };
        }
        None => {
            return flowPolicyResult {
                revision: policy.revision(),
                decision: flowDecision::insufficientEvidence,
            };
        }
        Some(flowDirection::inbound) => (),
    }
    let Some(socket) = flow.downcast_ref::<NEFilterSocketFlow>() else {
        return policy.evaluateInbound(None, None, None);
    };
    policy.evaluateInbound(
        endpoint(socket, false).map(|remote| remote.ip()),
        endpoint(socket, true),
        protocol(unsafe { socket.socketType() }, unsafe {
            socket.socketProtocol()
        }),
    )
}
#[cfg(target_os = "macos")]
#[allow(deprecated)] // Public legacy endpoint API; no DNS guessing from remoteHostname.
pub(crate) fn endpoint(
    socket: &objc2_network_extension::NEFilterSocketFlow,
    local: bool,
) -> Option<SocketAddr> {
    use objc2_network_extension::NWHostEndpoint;
    let endpoint = unsafe {
        if local {
            socket.localEndpoint()
        } else {
            socket.remoteEndpoint()
        }
    }?;
    let endpoint = endpoint.downcast_ref::<NWHostEndpoint>()?;
    let host = unsafe { endpoint.hostname() };
    let port = unsafe { endpoint.port() };
    destination(
        unsafe { socket.socketFamily() },
        &boundedString(&host, 255)?,
        &boundedString(&port, 5)?,
    )
}
#[cfg(target_os = "macos")]
pub(crate) fn verdict(
    result: &crate::control::flows::flowPolicyResult,
) -> Option<objc2::rc::Retained<objc2_network_extension::NEFilterNewFlowVerdict>> {
    use objc2_network_extension::NEFilterNewFlowVerdict;
    match definiteVerdict(result.decision) {
        Some(true) => Some(unsafe { NEFilterNewFlowVerdict::allowVerdict() }),
        Some(false) => Some(unsafe { NEFilterNewFlowVerdict::dropVerdict() }),
        None => None,
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn onlyNativeConcreteDirectionAndTransportAreClassified() {
        assert_eq!(direction(1), Some(flowDirection::inbound));
        assert_eq!(direction(2), Some(flowDirection::outbound));
        for value in [-1, 0, 3] {
            assert_eq!(direction(value), None);
        }
        assert_eq!(protocol(1, 6), Some(socketProtocol::tcp));
        assert_eq!(protocol(2, 17), Some(socketProtocol::udp));
        assert_eq!(protocol(2, 6), None);
        assert_eq!(protocol(3, 17), None);
        for value in [-1, 0, 1, 255] {
            assert_eq!(protocol(1, value), None);
        }
    }
    #[test]
    fn absentEvidenceNeverBecomesNativeAllow() {
        assert_eq!(definiteVerdict(flowDecision::allow), Some(true));
        assert_eq!(
            definiteVerdict(flowDecision::block { ruleIndex: 0 }),
            Some(false)
        );
        assert_eq!(definiteVerdict(flowDecision::insufficientEvidence), None);
        assert_eq!(definiteVerdict(flowDecision::outOfScope), None);
    }
    #[test]
    fn decodedMetadataPreservesPolicyAndUnknownVerdicts() {
        use crate::control::{firewall::subnetBlock, flows::flowPolicy};
        let policy = flowPolicy::new(
            9,
            &[subnetBlock {
                network: "192.0.2.0".parse().unwrap(),
                prefixLength: 24,
                port: 443,
                protocol: socketProtocol::tcp,
            }],
        )
        .unwrap();
        for (nativeDirection, family, host, port, socketType, nativeProtocol, expected) in [
            (2, 2, "192.0.2.1", "443", 1, 6, Some(false)),
            (2, 2, "192.0.3.1", "443", 1, 6, Some(true)),
            (2, 2, "192.0.2.1", "443", 2, 17, Some(true)),
            (2, 2, "localhost", "443", 1, 6, None),
            (2, 2, "192.0.2.1", "0", 1, 6, None),
            (2, 2, "0.0.0.0", "443", 1, 6, None),
            (2, 30, "::", "443", 1, 6, None),
            (2, 2, "192.0.2.1", "443", 2, 6, None),
            (0, 2, "192.0.2.1", "443", 1, 6, None),
            (1, 2, "192.0.2.1", "443", 1, 6, None),
        ] {
            let result = policy.evaluate(
                direction(nativeDirection),
                destination(family, host, port),
                protocol(socketType, nativeProtocol),
            );
            assert_eq!(result.revision, 9);
            assert_eq!(definiteVerdict(result.decision), expected, "{host}:{port}");
        }
    }
    #[test]
    fn numericEndpointsNeverResolveNamesOrCoerceFamilies() {
        assert_eq!(
            destination(2, "127.0.0.1", "443"),
            Some("127.0.0.1:443".parse().unwrap())
        );
        assert_eq!(
            destination(30, "::1", "443"),
            Some("[::1]:443".parse().unwrap())
        );
        for (family, host, port) in [
            (2, "localhost", "443"),
            (2, "::1", "443"),
            (30, "127.0.0.1", "443"),
            (2, "127.0.0.1", "https"),
            (2, "127.0.0.1", "65536"),
            (30, "fe80::1%en0", "443"),
            (2, "127.0.0.1", "+443"),
            (2, "127.0.0.1", ""),
            (0, "127.0.0.1", "443"),
        ] {
            assert_eq!(destination(family, host, port), None);
        }
        assert_eq!(destination(2, &"1".repeat(256), "443"), None);
    }
}
