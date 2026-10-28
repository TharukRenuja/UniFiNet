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
