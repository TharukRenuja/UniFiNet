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
