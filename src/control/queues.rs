//! Explicit persistent native shaping changes. No automatic cleanup or rollback.
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    io,
    time::{Duration, Instant},
};
#[derive(Clone, Copy, Debug)]
pub struct tbfRequest {
    pub interfaceIndex: u32,
    pub handle: u32,
    pub rateBytesPerSecond: u64,
    pub burstBytes: u32,
    pub backlogBytes: u32,
}
/// Create Linux root TBF with explicit nonzero major handle, CREATE|EXCL and no REPLACE.
/// May replace implicit handle-zero defaults. Refuses explicit foreign roots.
/// Policy persists after process exit. Caller must arrange explicit native cleanup.
/// ACK is not measured rate enforcement; errors may follow a submitted/applied change.
pub fn createTokenBucket(timeout: Duration, request: tbfRequest) -> io::Result<()> {
    if timeout.is_zero()
        || request.interfaceIndex == 0
        || request.interfaceIndex > i32::MAX as u32
        || request.handle == 0
        || request.handle & 0xffff != 0
        || request.handle >= 0xffff0000
        || request.rateBytesPerSecond == 0
        || request.rateBytesPerSecond > 1_000_000_000_000
        || request.burstBytes == 0
        || request.backlogBytes < request.burstBytes
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid TBF request",
        ));
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Invalid shaping deadline"))?;
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::queueChanges::create(deadline, request)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TBF provider unavailable",
        ))
    }
}

/// Explicitly remove a Linux root TBF matching index/handle/kind in the current namespace.
/// This is not a lifetime token: privileged replacement or index/handle reuse can target a newer TBF.
/// Call only while the application controls the interface lifecycle. No retry/rollback.
pub fn removeTokenBucket(timeout: Duration, interfaceIndex: u32, handle: u32) -> io::Result<()> {
    if timeout.is_zero()
        || interfaceIndex == 0
        || interfaceIndex > i32::MAX as u32
        || handle == 0
        || handle & 0xffff != 0
        || handle >= 0xffff0000
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid TBF removal",
        ));
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Invalid shaping deadline"))?;
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::queueChanges::remove(deadline, interfaceIndex, handle)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TBF provider unavailable",
        ))
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn rejectBeforeSubmission() {
        for handle in [0, 1, 0xffff0000] {
            assert_eq!(
                removeTokenBucket(Duration::from_secs(1), 1, handle)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        assert_eq!(
            createTokenBucket(
                Duration::ZERO,
                tbfRequest {
                    interfaceIndex: 1,
                    handle: 0x10000,
                    rateBytesPerSecond: 1,
                    burstBytes: 1,
                    backlogBytes: 1
                }
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}

#[cfg(windows)]
pub use crate::platform::windows::shaping::{
    shapeWindowsTcp, shapeWindowsUdp, windowsShapingError, windowsSocketShaper, windowsUdpShaper,
};

/// Explicit caller-reserved macOS dummynet pipe configuration, not packet selection.
/// Pipe IDs are global and reusable; the caller must own this ID and serialize all native
/// administrators for its entire lifecycle. Existing pipes with this ID can be overwritten.
#[derive(Clone, Copy, Debug)]
pub struct macosPipeRequest {
    pub pipeId: u16,
    pub rateBitsPerSecond: u32,
    pub delayMillis: u32,
}

#[derive(Debug)]
pub struct macosShapingError {
    pub changeMayBeApplied: bool,
    pub nativeOsError: Option<i32>,
    pub exitCode: Option<i32>,
    pub childReaped: bool,
}
impl std::fmt::Display for macosShapingError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Dedicated pipe operation failed; inspect native state before retrying")
    }
}
impl std::error::Error for macosShapingError {}

/// Configures only an explicitly reserved global macOS pipe using the installed /sbin/dnctl.
/// Host must already own and install its PF packet-selection rules and enable PF externally.
/// No automatic pipe allocation, ownership discovery, PF/global rule changes or cleanup occurs.
/// Other pipe parameters use native tool/kernel defaults; existing custom options are not retained.
/// Configuration persists on process exit. Success is command acknowledgment, not measured rate.
/// Native spawn/kill/reap and filesystem work can exceed timeout; an error after spawning may
/// follow an applied change. No rollback is attempted. Requires an already privileged caller.
pub fn configureMacosPipe(timeout: Duration, request: macosPipeRequest) -> io::Result<()> {
    let deadline = pipeDeadline(timeout, request.pipeId)?;
    if request.rateBitsPerSecond == 0
        || request.rateBitsPerSecond > i32::MAX as u32
        || request.delayMillis > 60000
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid dedicated pipe rate or delay",
        ));
    }
    #[cfg(target_os = "macos")]
    {
        crate::platform::macos::shaping::configure(deadline, request)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "macOS dedicated pipe provider unavailable",
        ))
    }
}

/// Removes only the caller-reserved global pipe ID, never PF rules or other pipe IDs.
/// Caller must ensure this ID has not been reassigned and no foreign selectors depend on it.
/// Remove the owned packet-selection rules first; this API does not coordinate those changes.
pub fn removeMacosPipe(timeout: Duration, pipeId: u16) -> io::Result<()> {
    let deadline = pipeDeadline(timeout, pipeId)?;
    #[cfg(target_os = "macos")]
    {
        crate::platform::macos::shaping::remove(deadline, pipeId)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "macOS dedicated pipe provider unavailable",
        ))
    }
}
fn pipeDeadline(timeout: Duration, pipeId: u16) -> io::Result<Instant> {
    if timeout.is_zero() || pipeId == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid dedicated pipe ID or timeout",
        ));
    }
    Instant::now().checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid dedicated pipe deadline",
        )
    })
}
