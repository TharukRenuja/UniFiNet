//! Borrow native callback evidence; retain no native objects or audit tokens.
#![allow(non_snake_case)]
use crate::observe::reports::macosFlowReport;
use objc2_network_extension::{NEFilterReport, NEFilterSocketFlow};
pub(crate) fn decode(report: &NEFilterReport) -> macosFlowReport {
    let event = unsafe { report.event() }.0;
    let flow = unsafe { report.flow() };
    let socket = flow
        .as_ref()
        .and_then(|value| value.downcast_ref::<NEFilterSocketFlow>());
    let flowId = flow.as_ref().and_then(|value| {
        let identifier = unsafe { value.identifier().UUIDString() };
        super::filter::boundedString(&identifier, 36)
            .filter(|value| value.len() == 36 && value.is_ascii())
    });
    let appIdentifier = flow
        .as_ref()
        .and_then(|value| unsafe { value.sourceAppIdentifier() })
        .and_then(|value| super::filter::boundedString(&value, 1024));
    macosFlowReport {
        event,
        action: unsafe { report.action() }.0,
        flowId,
        appIdentifier,
        direction: flow.as_ref().map(|value| unsafe { value.direction() }.0),
        socketFamily: socket.map(|value| unsafe { value.socketFamily() }),
        socketType: socket.map(|value| unsafe { value.socketType() }),
        socketProtocol: socket.map(|value| unsafe { value.socketProtocol() }),
        localEndpoint: socket.and_then(|value| super::filter::endpoint(value, true)),
        remoteEndpoint: socket.and_then(|value| super::filter::endpoint(value, false)),
        nativeByteCounts: crate::observe::reports::nativeCounts(event, || unsafe {
            (
                report.bytesInboundCount() as u64,
                report.bytesOutboundCount() as u64,
            )
        }),
    }
}

#[cfg(feature = "macosXpc")]
pub(crate) fn readPage(
    access: &crate::observe::access::macosReportAccess,
    limit: usize,
) -> std::io::Result<crate::observe::access::macosReportPage> {
    let connection = objc2_foundation::NSXPCConnection::currentConnection().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "No native XPC caller context",
        )
    })?;
    access.readForUser(connection.effectiveUserIdentifier(), limit)
}
#[cfg(all(test, feature = "macosXpc"))]
mod checks {
    use super::*;
    #[test]
    fn noCallerContextCannotReadEvenExplicitRootGrant() {
        use crate::observe::{access::newMacosReportAccess, reports::macosFilterReports};
        let source = std::sync::Arc::new(macosFilterReports::new(1, None).unwrap());
        let access = newMacosReportAccess(source);
        access.replaceReaders(1, &[0]).unwrap();
        assert!(
            matches!(readPage(&access, 1), Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied)
        );
    }
}
