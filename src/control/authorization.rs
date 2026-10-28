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
    if !sender.starts_with(':')
        || sender.len() > 255
        || sender.len() < 4
        || !sender[1..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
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
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Invalid deadline"))?;
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::authorization::check(sender, action, expectedAuthorityUid, deadline)
            .await
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = deadline;
        Err(io::ErrorKind::Unsupported.into())
    }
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
    /// Host must prove sender and nativePrincipal name the SAME system-bus connection,
    /// deriving both from trusted headers/credentials, and retain grant/scope coordination.
    /// A challenge alone never grants a ticket. Revocation is checked before and after await.
    /// No policy installation or prompt; apply/commit the returned ticket using existing APIs.
    pub async fn approveRequest(
        &self,
        session: &super::flows::policyRequestSession,
        request: &super::flows::policyRequest,
        nativePrincipal: &[u8],
        current: &super::flows::flowPolicyState,
        sender: &str,
        timeout: Duration,
        lifetime: Duration,
    ) -> io::Result<super::flows::policyTicket> {
        session.check(request, nativePrincipal)?;
        if lifetime.is_zero() || lifetime > Duration::from_secs(300) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid approval lifetime",
            ));
        }
        let action = self.action(request.update());
        let result = checkLinuxAction(sender, action, self.authorityUid, timeout).await?;
        if !result.authorized {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Native action not authorized",
            ));
        }
        session.approve(request, nativePrincipal, current, lifetime)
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
