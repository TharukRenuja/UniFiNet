//! Explicit macOS XPC identity policy; no activation or action authorization.
#![allow(non_snake_case, non_camel_case_types)]
use std::{fmt, io};
/// Trusted expected Apple-issued developer identity. This is policy, not authenticated evidence.
/// No wildcards, arbitrary requirement text, ad-hoc signature allowance or action grants.
pub struct macosXpcIdentity {
    requirement: String,
}
impl fmt::Debug for macosXpcIdentity {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str("macosXpcIdentity { <redacted> }")
    }
}
impl macosXpcIdentity {
    /// Canonical trusted policy text, not proof that any peer has met it. Avoid logging identities.
    pub fn requirement(&self) -> &str {
        &self.requirement
    }
}
/// Requires a10-character uppercase-alphanumeric Team ID and a1..255-byte ASCII code-signing identifier (normally the bundle ID).
/// Values must come from trusted host configuration, never a connecting peer's claims.
pub fn newMacosXpcIdentity(teamId: &str, signingId: &str) -> io::Result<macosXpcIdentity> {
    if teamId.len() != 10
        || !teamId
            .bytes()
            .all(|value| value.is_ascii_uppercase() || value.is_ascii_digit())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid Apple Team ID",
        ));
    }
    validateService(signingId)?;
    Ok(macosXpcIdentity {
        requirement: format!(
            "anchor apple generic and identifier \"{signingId}\" and certificate leaf[subject.OU] = \"{teamId}\""
        ),
    })
}
pub(crate) fn validateService(name: &str) -> io::Result<()> {
    if name.is_empty()
        || name.len() > 255
        || name.split('.').any(str::is_empty)
        || !name
            .bytes()
            .all(|value| value.is_ascii_alphanumeric() || value == b'.' || value == b'-')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected a bounded ASCII service or signing identifier",
        ));
    }
    Ok(())
}
/// Explicit launchd lookup namespace; system does not grant administrative authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum macosXpcScope {
    user,
    system,
}
/// Version1 response status. Errors carry no data; success carries one bounded binary page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum macosReportStatus {
    success = 0,
    denied = 1,
    invalidRequest = 2,
    unavailable = 3,
    internalError = 4,
}
impl TryFrom<u32> for macosReportStatus {
    type Error = io::Error;
    fn try_from(code: u32) -> io::Result<Self> {
        match code {
            0 => Ok(Self::success),
            1 => Ok(Self::denied),
            2 => Ok(Self::invalidRequest),
            3 => Ok(Self::unavailable),
            4 => Ok(Self::internalError),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Unknown report response status",
            )),
        }
    }
}
/// Bounded native XPC failure classification. Display/Debug omit the native domain and userInfo.
/// Inspect the optional domain explicitly; None means omitted because its native length exceeded
/// the256-byte bound. The native numeric code is retained without assuming its meaning.
#[cfg(feature = "macosFilter")]
pub struct macosXpcError {
    pub domain: Option<String>,
    pub code: isize,
}
#[cfg(feature = "macosFilter")]
impl fmt::Debug for macosXpcError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("macosXpcError")
            .field("code", &self.code)
            .finish_non_exhaustive()
    }
}
#[cfg(feature = "macosFilter")]
impl fmt::Display for macosXpcError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str("Native XPC request failed")
    }
}
#[cfg(feature = "macosFilter")]
impl std::error::Error for macosXpcError {}
/// Validated response body; a rejection contains no report data.
#[cfg(feature = "macosFilter")]
pub enum macosReportResponse {
    page(crate::observe::reports::macosReportPage),
    rejected(macosReportStatus),
}
/// Validates a response against one host-owned pending request before decoding its page.
/// The host must separately track deadlines, consume the pending request exactly once, and
/// bind this response to its authenticated connection. This function retains no request state.
#[cfg(feature = "macosFilter")]
pub fn decodeMacosReportResponse(
    expectedRequestId: u64,
    requestedLimit: usize,
    requestId: u64,
    status: u32,
    data: Option<&[u8]>,
) -> io::Result<macosReportResponse> {
    use crate::observe::reports::{macosReportPage, maxMacosReportRecords};
    if expectedRequestId == 0 || !(1..=maxMacosReportRecords).contains(&requestedLimit) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid pending report request",
        ));
    }
    if requestId != expectedRequestId {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Report response request mismatch",
        ));
    }
    let status = macosReportStatus::try_from(status)?;
    match (status, data) {
        (macosReportStatus::success, Some(bytes)) => {
            let page = macosReportPage::decode(bytes)?;
            if page.reports.len() > requestedLimit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Report response exceeds requested limit",
                ));
            }
            Ok(macosReportResponse::page(page))
        }
        (macosReportStatus::success, None) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Successful response has no page",
        )),
        (_, Some(_)) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Rejected response contains data",
        )),
        (_, None) => Ok(macosReportResponse::rejected(status)),
    }
}
#[cfg(feature = "macosFilter")]
#[path = "admission.rs"]
mod admission;
#[cfg(feature = "macosFilter")]
#[path = "exchange.rs"]
mod exchange;
#[cfg(all(feature = "macosFilter", target_os = "macos"))]
pub(crate) use admission::reportRequestGate;
#[cfg(feature = "macosFilter")]
pub use admission::{macosReportMinInterval, maxMacosReportConnections};
#[cfg(all(feature = "macosFilter", any(target_os = "macos", test)))]
#[path = "inbox.rs"]
mod inbox;
#[cfg(all(target_os = "macos", feature = "macosFilter"))]
pub use crate::platform::macos::xpc::{
    macosReportClient, macosReportServer, newMacosReportClient, newMacosReportServer,
};
#[cfg(target_os = "macos")]
pub use crate::platform::macos::xpc::{
    macosReportInterfaces, macosReportRequests, macosReportResponses, newMacosReportInterfaces,
    newMacosXpcConnection, newMacosXpcListener,
};
#[cfg(feature = "macosFilter")]
pub use exchange::{macosReportExchange, newMacosReportExchange};
#[cfg(all(feature = "macosFilter", target_os = "macos"))]
pub(crate) use inbox::reportInbox;
#[cfg(test)]
mod checks {
    use super::*;
    #[cfg(feature = "macosFilter")]
    #[test]
    fn responseEnvelopeRequiresMatchingRequestAndConsistentBody() {
        use crate::observe::reports::macosReportPage;
        let page = macosReportPage {
            grantRevision: 1,
            reports: vec![],
            droppedReports: 0,
            nativeReportsLost: None,
        };
        let bytes = page.encode().unwrap();
        assert!(matches!(
            decodeMacosReportResponse(9, 1, 9, 0, Some(&bytes)).unwrap(),
            macosReportResponse::page(_)
        ));
        let record = crate::observe::reports::macosFlowReport {
            processes: None,
            event: 3,
            action: 1,
            flowId: None,
            appIdentifier: None,
            direction: None,
            socketFamily: None,
            socketType: None,
            socketProtocol: None,
            localEndpoint: None,
            remoteEndpoint: None,
            nativeByteCounts: None,
        };
        let larger = macosReportPage {
            reports: vec![record.clone(), record],
            ..page
        }
        .encode()
        .unwrap();
        assert!(decodeMacosReportResponse(9, 1, 9, 0, Some(&larger)).is_err());
        assert!(
            matches!(decodeMacosReportResponse(9, 2, 9, 0, Some(&larger)).unwrap(), macosReportResponse::page(value) if value.reports.len() == 2)
        );
        for status in 1..=4 {
            assert!(
                matches!(decodeMacosReportResponse(9, 1, 9, status, None).unwrap(), macosReportResponse::rejected(value) if value as u32 == status)
            );
            assert!(decodeMacosReportResponse(9, 1, 9, status, Some(&bytes)).is_err());
        }
        for (expected, limit, received, status, data) in [
            (0, 1, 0, 0, Some(bytes.as_slice())),
            (9, 0, 9, 0, Some(bytes.as_slice())),
            (9, 257, 9, 0, Some(bytes.as_slice())),
            (9, 1, 0, 0, Some(bytes.as_slice())),
            (9, 1, 10, 0, Some(bytes.as_slice())),
            (9, 1, 9, 5, None),
            (9, 1, 9, 0, None),
            (9, 1, 9, 0, Some(&[])),
        ] {
            assert!(decodeMacosReportResponse(expected, limit, received, status, data).is_err());
        }
    }
    #[test]
    fn responseStatusDoesNotCoerceUnknownOrErrorIntoSuccess() {
        for value in [
            macosReportStatus::success,
            macosReportStatus::denied,
            macosReportStatus::invalidRequest,
            macosReportStatus::unavailable,
            macosReportStatus::internalError,
        ] {
            assert_eq!(macosReportStatus::try_from(value as u32).unwrap(), value);
        }
        for code in [5, 255, u32::MAX] {
            assert!(macosReportStatus::try_from(code).is_err());
        }
    }
    #[test]
    fn signingIdentityRejectsRequirementInjection() {
        for team in [
            "",
            "ABCDEFGHI",
            "ABCDEFGHIJK",
            "abcDEFGHIJ",
            "ABCDEF-123",
            "ABCDE\"FGHI",
            "ABCDEFGHI\0",
        ] {
            assert!(newMacosXpcIdentity(team, "org.unifinet.host").is_err());
        }
        for bundle in [
            "",
            ".org.test",
            "org..test",
            "org.test.",
            "org.test\" or true",
            "org.test\0",
            "org.test/peer",
            "org.test;peer",
            "org.测试",
        ] {
            assert!(newMacosXpcIdentity("ABCDEFGHIJ", bundle).is_err());
        }
        assert!(newMacosXpcIdentity("ABCDEFGHIJ", &"a".repeat(256)).is_err());
        let policy = newMacosXpcIdentity("AB12CD34EF", "org.unifinet.host").unwrap();
        assert_eq!(
            policy.requirement,
            "anchor apple generic and identifier \"org.unifinet.host\" and certificate leaf[subject.OU] = \"AB12CD34EF\""
        );
        assert!(!format!("{policy:?}").contains("AB12CD34EF"));
    }
    #[test]
    fn serviceNamesAreBoundedAndCannotInjectNativePolicy() {
        for name in [
            "",
            "relative/name",
            "a..b",
            "service\0",
            "org.test\"",
            ".test",
            "test.",
        ] {
            assert!(validateService(name).is_err());
        }
        validateService("org.unifinet.provider-1").unwrap();
        validateService(&"a".repeat(255)).unwrap();
        assert!(validateService(&"a".repeat(256)).is_err());
    }
}
