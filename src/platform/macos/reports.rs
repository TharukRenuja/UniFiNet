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

impl crate::observe::reports::macosReportPage {
    /// Copies bounded wire data to an owned native reply object; this does not send a reply.
    /// Encoding failure leaves this owned page available to the caller.
    pub fn toNativeData(&self) -> std::io::Result<objc2::rc::Retained<objc2_foundation::NSData>> {
        Ok(objc2_foundation::NSData::with_bytes(&self.encode()?))
    }
    /// Reads a bounded immutable NSData reply; no authentication or class/interface policy.
    /// The host must prevent concurrent mutation and authenticate/admit the transport separately.
    pub fn fromNativeData(data: &objc2_foundation::NSData) -> std::io::Result<Self> {
        let length = data.length();
        if !(32..=crate::observe::reports::maxMacosReportBytes).contains(&length) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Invalid native report size",
            ));
        }
        let mut bytes = vec![0u8; length];
        let pointer = std::ptr::NonNull::new(bytes.as_mut_ptr().cast())
            .ok_or_else(|| std::io::Error::other("Missing report buffer"))?;
        unsafe {
            data.getBytes_length(pointer, length);
        }
        Self::decode(&bytes)
    }
}
#[cfg(test)]
mod wireChecks {
    #[test]
    fn nativeReplyIsBoundedAndRetainsPageOnEncodingFailure() {
        use crate::observe::reports::{macosReportPage, maxMacosReportBytes};
        use objc2_foundation::NSData;
        let mut page = macosReportPage {
            grantRevision: 1,
            droppedReports: 0,
            nativeReportsLost: None,
            reports: Vec::new(),
        };
        let data = page.toNativeData().unwrap();
        assert_eq!(data.length(), 32);
        assert_eq!(
            macosReportPage::fromNativeData(&data)
                .unwrap()
                .encode()
                .unwrap(),
            page.encode().unwrap()
        );
        let oversized = NSData::with_bytes(&vec![0; maxMacosReportBytes + 1]);
        assert!(macosReportPage::fromNativeData(&oversized).is_err());
        page.grantRevision = 0;
        assert!(page.toNativeData().is_err());
        assert_eq!(page.grantRevision, 0);
    }
}
