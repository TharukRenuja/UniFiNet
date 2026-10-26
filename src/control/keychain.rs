//! Named policy-key custody, distinct from account-bound key wrapping.
#![allow(non_snake_case, non_camel_case_types)]
use std::io;
use zeroize::Zeroizing;

/// Native Security.framework status without secret or scope text.
#[derive(Debug)]
pub struct keychainStatus {
    pub nativeStatus: i32,
}
impl std::fmt::Display for keychainStatus {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output.write_str("Native policy keychain operation failed")
    }
}
impl std::error::Error for keychainStatus {}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) struct keychainScope {
    pub(crate) accessGroup: String,
    pub(crate) service: String,
    pub(crate) account: String,
}
fn scope(group: &str, service: &str, account: &str) -> io::Result<keychainScope> {
    if group.is_empty()
        || group.len() > 255
        || !group
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
        || [service, account]
            .iter()
            .any(|value| value.is_empty() || value.len() > 128 || value.contains('\0'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid policy keychain scope",
        ));
    }
    fn hex(value: &str) -> String {
        let digits = b"0123456789abcdef";
        let mut output = String::with_capacity(value.len() * 2);
        for byte in value.bytes() {
            output.push(digits[usize::from(byte >> 4)] as char);
            output.push(digits[usize::from(byte & 15)] as char);
        }
        output
    }
    Ok(keychainScope {
        accessGroup: group.to_owned(),
        service: format!("org.unifinet.policy.v1.{}", hex(service)),
        account: hex(account),
    })
}
/// Add a caller-generated uniform random32-byte key exclusively; never update an existing item.
/// Scope is trusted host configuration, never request/ciphertext claims. macOS10.15+ uses only
/// the Data Protection Keychain, explicit entitled access group, non-synchronizable
/// WhenUnlockedThisDeviceOnly storage and authentication UI forbidden. No unlock, signing,
/// prompting, legacy-keychain fallback, file writes or native policy installation.
/// Service/account UTF8 names are1..128 bytes and hex-namespaced; access group is1..255 ASCII
/// letters/digits/dots/hyphens. Identifiers are metadata, not encrypted secret scope names.
/// Missing entitlements, locked storage or required interaction remain explicit native errors.
/// Same-access-group callers/privileged compromise are outside this boundary. Native work can
/// block. Own temporary key storage is zeroized; caller/native copies differ.
/// Other platforms return Unsupported before native work.
pub fn createPolicyKey(
    group: &str,
    service: &str,
    account: &str,
    key: &[u8; 32],
) -> io::Result<()> {
    let scope = scope(group, service, account)?;
    #[cfg(target_os = "macos")]
    {
        crate::platform::macos::keychain::create(&scope, key)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (scope, key);
        Err(unsupported())
    }
}
/// Read exactly32 bytes; NotFound never generates a replacement. Authenticate sealed policy
/// before trusting recovery: custody is not approval, a revision anchor or rollback protection.
/// Native result allocation precedes the32-byte check. Returned Rust storage clears on drop;
/// caller copies/native buffers differ. No prompts or access-group-wide search fallback.
pub fn readPolicyKey(group: &str, service: &str, account: &str) -> io::Result<Zeroizing<[u8; 32]>> {
    let scope = scope(group, service, account)?;
    #[cfg(target_os = "macos")]
    {
        crate::platform::macos::keychain::read(&scope)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = scope;
        Err(unsupported())
    }
}
/// Delete only the named non-synchronizable item in the explicit entitled access group.
/// Host authorizes deletion and serializes lifecycle: this is named deletion, not compare-and-
/// delete of a prior read; same-group callers can race replacement. Missing is NotFound.
/// Losing this key can make encrypted policies unrecoverable; copies already read remain.
pub fn deletePolicyKey(group: &str, service: &str, account: &str) -> io::Result<()> {
    let scope = scope(group, service, account)?;
    #[cfg(target_os = "macos")]
    {
        crate::platform::macos::keychain::delete(&scope)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = scope;
        Err(unsupported())
    }
}
#[cfg(not(target_os = "macos"))]
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "Named policy keychain unavailable on this platform",
    )
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn scopeEncodingIsBoundedExactAndNamespaced() {
        let first = scope("TEAM.test", "service", "account").unwrap();
        assert_eq!(first.accessGroup, "TEAM.test");
        assert_eq!(first.service, "org.unifinet.policy.v1.73657276696365");
        assert_eq!(first.account, "6163636f756e74");
        assert_ne!(
            first.service,
            scope("TEAM.test", "Service", "account").unwrap().service
        );
        assert_ne!(
            first.account,
            scope("TEAM.test", "service", "Account").unwrap().account
        );
        assert_ne!(
            scope("TEAM.test", "a:b", "c").unwrap().service,
            scope("TEAM.test", "a", "b:c").unwrap().service
        );
        assert!(scope("TEAM.test", "é", "名字").is_ok());
        assert!(scope("TEAM.test", &"s".repeat(128), &"a".repeat(128)).is_ok());
        for group in ["", "TEAM.*", "TEAM group", "TEAM\0group", &"a".repeat(256)] {
            assert!(scope(group, "s", "a").is_err());
        }
        for value in ["", "x\0y", &"a".repeat(129)] {
            assert!(scope("TEAM.test", value, "a").is_err());
            assert!(scope("TEAM.test", "s", value).is_err());
        }
    }
}
