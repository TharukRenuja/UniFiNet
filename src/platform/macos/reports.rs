//! Borrow native callback evidence; retain no native objects or audit tokens.
#![allow(non_snake_case)]
use crate::observe::reports::macosFlowReport;
use objc2_network_extension::{NEFilterReport, NEFilterSocketFlow};
pub(crate) fn decode(
    report: &NEFilterReport,
    captureProcesses: bool,
) -> std::io::Result<macosFlowReport> {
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
    Ok(macosFlowReport {
        processes: if captureProcesses {
            Some(match flow.as_deref() {
                Some(flow) => flowProcesses(flow)?,
                None => crate::observe::reports::macosFlowProcesses {
                    sourceApp: None,
                    sourceProcess: None,
                },
            })
        } else {
            None
        },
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
    })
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

#[repr(C)]
#[derive(Clone, Copy)]
struct auditToken {
    values: [u32; 8],
}
#[link(name = "bsm")]
unsafe extern "C" {
    fn audit_token_to_pid(token: auditToken) -> i32;
    fn audit_token_to_pidversion(token: auditToken) -> i32;
}
fn auditProcess(
    data: &objc2_foundation::NSData,
) -> std::io::Result<crate::observe::reports::macosAuditProcess> {
    if data.length() != std::mem::size_of::<auditToken>() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Invalid native flow audit token size",
        ));
    }
    let mut token = auditToken { values: [0; 8] };
    let pointer = std::ptr::NonNull::from(&mut token).cast();
    unsafe {
        data.getBytes_length(pointer, std::mem::size_of::<auditToken>());
    }
    let processId = unsafe { audit_token_to_pid(token) };
    if processId <= 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Invalid native flow process ID",
        ));
    }
    Ok(crate::observe::reports::macosAuditProcess {
        processId: processId as u32,
        processVersion: unsafe { audit_token_to_pidversion(token) },
    })
}
pub(crate) fn flowProcesses(
    flow: &objc2_network_extension::NEFilterFlow,
) -> std::io::Result<crate::observe::reports::macosFlowProcesses> {
    use objc2::sel;
    use objc2_foundation::NSObjectProtocol;
    let app = if flow.respondsToSelector(sel!(sourceAppAuditToken)) {
        unsafe { flow.sourceAppAuditToken() }
    } else {
        None
    };
    let process = if flow.respondsToSelector(sel!(sourceProcessAuditToken)) {
        unsafe { flow.sourceProcessAuditToken() }
    } else {
        None
    };
    Ok(crate::observe::reports::macosFlowProcesses {
        sourceApp: app.as_deref().map(auditProcess).transpose()?,
        sourceProcess: process.as_deref().map(auditProcess).transpose()?,
    })
}
#[cfg(test)]
mod auditChecks {
    use super::*;
    use objc2_foundation::NSData;
    #[test]
    fn nativeAccessorsValidateSizePidAndKeepVersion() {
        for size in [0, 31, 33] {
            assert_eq!(
                auditProcess(&NSData::with_bytes(&vec![0; size]))
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::InvalidData
            );
        }
        assert!(auditProcess(&NSData::with_bytes(&[0; 32])).is_err());
        let mut bytes = [0; 32];
        bytes[20..24].copy_from_slice(&42u32.to_ne_bytes());
        bytes[28..32].copy_from_slice(&17i32.to_ne_bytes());
        let evidence = auditProcess(&NSData::with_bytes(&bytes)).unwrap();
        assert_eq!((evidence.processId, evidence.processVersion), (42, 17));
        assert!(!format!("{evidence:?}").contains("42"));
        bytes[20..24].copy_from_slice(&(-1i32).to_ne_bytes());
        assert!(auditProcess(&NSData::with_bytes(&bytes)).is_err());
    }
}
