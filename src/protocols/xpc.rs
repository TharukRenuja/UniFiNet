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
#[cfg(target_os = "macos")]
pub use crate::platform::macos::xpc::{
    macosReportInterfaces, macosReportRequests, macosReportResponses, newMacosReportInterfaces,
    newMacosXpcConnection, newMacosXpcListener,
};
#[cfg(test)]
mod checks {
    use super::*;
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
