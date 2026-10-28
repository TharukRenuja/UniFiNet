//! Native action evidence; host retains exact-request approval and enforcement coordination.
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    io,
    time::{Duration, Instant},
};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct actionAuthorization {
    pub authorized: bool,
    pub challenge: bool,
    /// System-bus supplied UID of the checked unique sender, rechecked after authorization.
    pub callerUid: u32,
}
/// Noninteractive polkit check for a unique sender copied from a trusted SYSTEM bus header.
/// Never accept a client-supplied sender/action. Uses the ambient system-bus connection;
/// deployment must control bus configuration/environment. Does not install policy or prompt.
/// expectedAuthorityUid comes from trusted deployment configuration (polkit may run as polkitd).
/// Result is transient evidence, not a ticket: recheck grants/peer and bind exact arguments
/// with policyRequestSession before effects. No executable identity or cross-OS equivalence.
pub async fn checkLinuxAction(
    sender: &str,
    action: &str,
    expectedAuthorityUid: u32,
    timeout: Duration,
) -> io::Result<actionAuthorization> {
    let deadline = actionDeadline(sender, action, expectedAuthorityUid, timeout)?;
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::authorization::check(
            sender,
            action,
            expectedAuthorityUid,
            deadline,
            false,
        )
        .await
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = deadline;
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Timeout after a prompt check. Acknowledgement only confirms the authority accepted cancel,
/// not that a desktop dialog has already disappeared. No authorization result is returned.
#[derive(Debug)]
pub struct actionAuthorizationTimeout {
    pub cancellationAcknowledged: bool,
}
impl std::fmt::Display for actionAuthorizationTimeout {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Authorization deadline expired; inspect cancellation acknowledgement")
    }
}
impl std::error::Error for actionAuthorizationTimeout {}

/// User-initiated interactive native check, with the same trust requirements as checkLinuxAction.
/// Deadline expiry rejects approval and awaits cancellation for at most one additional second.
/// Dropping the future schedules best-effort bounded cancellation on the connection executor;
/// shutdown can prevent acknowledgement. This never installs policy or automatically issues tickets.
/// Only invoke in response to an explicit user action; deployment provides policy and an agent.
pub async fn checkLinuxActionInteractive(
    sender: &str,
    action: &str,
    expectedAuthorityUid: u32,
    timeout: Duration,
) -> io::Result<actionAuthorization> {
    let deadline = actionDeadline(sender, action, expectedAuthorityUid, timeout)?;
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::authorization::check(
            sender,
            action,
            expectedAuthorityUid,
            deadline,
            true,
        )
        .await
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = deadline;
        Err(io::ErrorKind::Unsupported.into())
    }
}

fn actionDeadline(
    sender: &str,
    action: &str,
    expectedAuthorityUid: u32,
    timeout: Duration,
) -> io::Result<Instant> {
    if !validSender(sender)
        || action.is_empty()
        || action.len() > 255
        || !action
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        || expectedAuthorityUid == u32::MAX
        || timeout.is_zero()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid action authorization input",
        ));
    }
    Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Invalid deadline"))
}

fn validSender(sender: &str) -> bool {
    let Some(name) = sender.strip_prefix(':') else {
        return false;
    };
    sender.len() <= 255
        && name.contains('.')
        && name
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}
/// Canonical connection principal encoding for a trusted system-bus sender and native UID.
/// This encoding is not authentication. Initialize the gate from trusted bus credentials;
/// approveRequest confirms the UID against the live bus before issuing an exact ticket.
#[cfg(feature = "firewall")]
pub fn linuxBusPrincipal(sender: &str, callerUid: u32) -> io::Result<Vec<u8>> {
    if !validSender(sender) || callerUid == u32::MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid native bus principal",
        ));
    }
    let mut bytes = b"unifinet.linux.bus.v1\0".to_vec();
    bytes.extend_from_slice(&callerUid.to_be_bytes());
    bytes.extend_from_slice(sender.as_bytes());
    Ok(bytes)
}

/// Trusted deployment action IDs for exact publish/revoke operations, never request fields.
#[cfg(feature = "firewall")]
pub struct linuxPolicyActions<'a> {
    pub publish: &'a str,
    pub revoke: &'a str,
    pub authorityUid: u32,
}
#[cfg(feature = "firewall")]
impl linuxPolicyActions<'_> {
    /// Noninteractive native authorization joined to one exact admitted request ticket.
    /// Initialize session with linuxBusPrincipal(sender, callerUid) from trusted bus evidence.
    /// Native authorization confirms that UID; host retains grant/scope coordination.
    /// A challenge alone never grants a ticket. Revocation is checked before and after await.
    /// No policy installation or prompt; apply/commit the returned ticket using existing APIs.
    pub async fn approveRequest(
        &self,
        session: &super::flows::policyRequestSession,
        request: &super::flows::policyRequest,
        callerUid: u32,
        current: &super::flows::flowPolicyState,
        sender: &str,
        timeout: Duration,
        lifetime: Duration,
    ) -> io::Result<super::flows::policyTicket> {
        let nativePrincipal = linuxBusPrincipal(sender, callerUid)?;
        session.check(request, &nativePrincipal)?;
        if lifetime.is_zero() || lifetime > Duration::from_secs(300) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid approval lifetime",
            ));
        }
        let action = self.action(request.update());
        let result = checkLinuxAction(sender, action, self.authorityUid, timeout).await?;
        if !result.authorized || result.callerUid != callerUid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Native action not authorized",
            ));
        }
        session.approve(request, &nativePrincipal, current, lifetime)
    }
    fn action(&self, update: &super::flows::flowPolicyUpdate) -> &str {
        match update {
            super::flows::flowPolicyUpdate::publish { .. } => self.publish,
            super::flows::flowPolicyUpdate::revoke { .. } => self.revoke,
        }
    }
}
#[cfg(all(test, feature = "firewall"))]
mod checks {
    use super::*;
    use crate::control::flows::{flowPolicy, flowPolicyUpdate};
    #[test]
    fn actionComesFromExactUpdateKind() {
        let actions = linuxPolicyActions {
            publish: "org.test.publish",
            revoke: "org.test.revoke",
            authorityUid: 0,
        };
        assert_eq!(
            actions.action(&flowPolicyUpdate::publish {
                policy: flowPolicy::new(1, &[]).unwrap()
            }),
            "org.test.publish"
        );
        assert_eq!(
            actions.action(&flowPolicyUpdate::revoke { revision: 1 }),
            "org.test.revoke"
        );
    }
}
