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

/// Explicit Linux fq_codel configuration. Time values use native microseconds.
#[derive(Clone, Copy, Debug)]
pub struct fairQueueRequest {
    pub interfaceIndex: u32,
    pub handle: u32,
    pub packetLimit: u32,
    pub memoryLimitBytes: u32,
    pub targetMicros: u32,
    pub intervalMicros: u32,
    pub ecn: bool,
}
/// Create a persistent root fq_codel with CREATE|EXCL, without replacing explicit roots.
/// This controls queueing delay/fairness, not bandwidth. ACK is not performance evidence.
/// Caller owns interface lifecycle and explicit cleanup; no rollback, retry or elevation.
pub fn createFairQueue(timeout: Duration, request: fairQueueRequest) -> io::Result<()> {
    let deadline = queueDeadline(timeout, request.interfaceIndex, request.handle)?;
    if request.packetLimit == 0
        || request.memoryLimitBytes == 0
        || request.targetMicros == 0
        || request.intervalMicros < request.targetMicros
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid fair queue limits",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::queueChanges::createFair(deadline, request)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "fq_codel provider unavailable",
        ))
    }
}
/// Explicit removal by native interface/handle/kind; not an exclusive lifetime token.
/// Privileged replacement or interface/handle reuse requires external synchronization.
pub fn removeFairQueue(timeout: Duration, interfaceIndex: u32, handle: u32) -> io::Result<()> {
    let deadline = queueDeadline(timeout, interfaceIndex, handle)?;
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::queueChanges::removeFair(deadline, interfaceIndex, handle)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "fq_codel provider unavailable",
        ))
    }
}
fn queueDeadline(timeout: Duration, interfaceIndex: u32, handle: u32) -> io::Result<Instant> {
    if timeout.is_zero()
        || interfaceIndex == 0
        || interfaceIndex > i32::MAX as u32
        || handle == 0
        || handle & 0xffff != 0
        || handle >= 0xffff0000
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid queue target or deadline",
        ));
    }
    Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Invalid queue deadline"))
}

#[cfg(test)]
mod fairChecks {
    use super::*;
    #[test]
    fn invalidFairRequestsNeverSubmit() {
        let request = fairQueueRequest {
            interfaceIndex: 1,
            handle: 0x10000,
            packetLimit: 1024,
            memoryLimitBytes: 1_048_576,
            targetMicros: 5000,
            intervalMicros: 100000,
            ecn: true,
        };
        for invalid in [
            fairQueueRequest {
                packetLimit: 0,
                ..request
            },
            fairQueueRequest {
                memoryLimitBytes: 0,
                ..request
            },
            fairQueueRequest {
                targetMicros: 0,
                ..request
            },
            fairQueueRequest {
                intervalMicros: 1,
                ..request
            },
            fairQueueRequest {
                interfaceIndex: 0,
                ..request
            },
            fairQueueRequest {
                handle: 1,
                ..request
            },
        ] {
            assert_eq!(
                createFairQueue(Duration::from_secs(1), invalid)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        for timeout in [Duration::ZERO, Duration::MAX] {
            assert_eq!(
                createFairQueue(timeout, request).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(
                removeFairQueue(timeout, 1, 0x10000).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }
}

/// Linux FIFO accounting unit; both variants use native tail-drop behavior.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum fifoQueueKind {
    packets,
    bytes,
}
#[derive(Clone, Copy, Debug)]
pub struct fifoQueueRequest {
    pub interfaceIndex: u32,
    pub handle: u32,
    pub kind: fifoQueueKind,
    /// Native u32 limit in the selected unit. Zero explicitly requests a zero-length queue.
    pub limit: u32,
}
/// Creates a persistent Linux root pfifo/bfifo with CREATE|EXCL. No rate shaping.
/// Can replace an implicit handle-zero default; explicit roots are not replaced.
/// Requires caller-owned interface lifecycle and explicit removal. Native errors propagate;
/// a late error/timeout does not prove the submitted operation was unapplied.
pub fn createFifoQueue(timeout: Duration, request: fifoQueueRequest) -> io::Result<()> {
    let deadline = queueDeadline(timeout, request.interfaceIndex, request.handle)?;
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::queueChanges::createFifo(deadline, request)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "FIFO provider unavailable",
        ))
    }
}
/// Removes only the matching native interface/handle/kind. Index/handle reuse or privileged
/// replacement still requires consumer synchronization; this is not a lifetime token.
pub fn removeFifoQueue(
    timeout: Duration,
    interfaceIndex: u32,
    handle: u32,
    kind: fifoQueueKind,
) -> io::Result<()> {
    let deadline = queueDeadline(timeout, interfaceIndex, handle)?;
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::queueChanges::removeFifo(deadline, interfaceIndex, handle, kind)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (deadline, kind);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "FIFO provider unavailable",
        ))
    }
}
#[cfg(test)]
mod fifoChecks {
    use super::*;
    #[test]
    fn invalidFifoTargetsNeverSubmit() {
        for (timeout, index, handle) in [
            (Duration::ZERO, 1, 0x10000),
            (Duration::MAX, 1, 0x10000),
            (Duration::from_secs(1), 0, 0x10000),
            (Duration::from_secs(1), u32::MAX, 0x10000),
            (Duration::from_secs(1), 1, 0),
            (Duration::from_secs(1), 1, 1),
            (Duration::from_secs(1), 1, 0xffff0000),
        ] {
            for kind in [fifoQueueKind::packets, fifoQueueKind::bytes] {
                let request = fifoQueueRequest {
                    interfaceIndex: index,
                    handle,
                    kind,
                    limit: 0,
                };
                assert_eq!(
                    createFifoQueue(timeout, request).unwrap_err().kind(),
                    io::ErrorKind::InvalidInput
                );
                assert_eq!(
                    removeFifoQueue(timeout, index, handle, kind)
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::InvalidInput
                );
            }
        }
    }
}

/// Persistent Linux priority-band root scheduler; no rate guarantee or automatic cleanup.
#[derive(Clone, Copy, Debug)]
pub struct priorityQueueRequest {
    pub interfaceIndex: u32,
    pub handle: u32,
    pub bands: u8,
    pub priorityMap: [u8; 16],
}
/// Exclusively creates a root scheduler. Caller owns interface lifecycle and cleanup.
/// Explicit foreign roots are refused; implicit handle-zero defaults may be replaced.
pub fn createPriorityQueue(timeout: Duration, request: priorityQueueRequest) -> io::Result<()> {
    let deadline = queueDeadline(timeout, request.interfaceIndex, request.handle)?;
    if !(2..=16).contains(&request.bands)
        || request
            .priorityMap
            .iter()
            .any(|band| *band >= request.bands)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid priority bands/map",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::queueChanges::priorityChange(deadline, request, true)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Priority scheduler unavailable",
        ))
    }
}
/// Removes the named root handle/kind; handle reuse requires external writer synchronization.
pub fn removePriorityQueue(timeout: Duration, interfaceIndex: u32, handle: u32) -> io::Result<()> {
    let deadline = queueDeadline(timeout, interfaceIndex, handle)?;
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::queueChanges::priorityChange(
            deadline,
            priorityQueueRequest {
                interfaceIndex,
                handle,
                bands: 2,
                priorityMap: [0; 16],
            },
            false,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Priority scheduler unavailable",
        ))
    }
}

/// Kernel-side silent truncation bound for jitter: sch_netem.c caps `abs(q->jitter)` at
/// `INT_MAX` nanoseconds, so a larger submitted value is silently rewritten by the kernel.
/// Expressed in microseconds because `netemQueueRequest` carries native microseconds.
#[allow(non_upper_case_globals)]
const netemJitterMicros: u32 = (i32::MAX as u32) / 1_000;

/// Explicit Linux netem (network emulator) root queue discipline: added delay, jitter,
/// random packet loss and the native packet queue limit.
///
/// All three effects are emulation, not shaping guarantees: `delayMicros` is per-packet added
/// latency (zero is valid and means a pure loss/limit emulator), there is no bandwidth cap and
/// no measured-rate claim. `lossPercent` is the legacy random loss model: `None` and `Some(0)`
/// both disable loss; 100 approximates dropping every packet. The native field is a 32-bit
/// fraction of `UINT32_MAX`, not a percentage, and the platform encoder scales it; see
/// `netemLossRaw`. `limitPackets` is the native queue bound counted in packets, not bytes, and
/// is the caller's memory-sizing decision (the kernel default is 1000).
///
/// Delay and jitter travel as native 64-bit nanosecond attributes rather than the legacy
/// `tc_netem_qopt` fields: those are PSCHED scheduler ticks (64 ns on current kernels), not the
/// microseconds the UAPI comment claims, so they are left zero. The kernel does not require
/// jitter <= delay; samples below zero become immediate sends, which is emulation rather than an
/// error. Jitter above `netemJitterMicros` is refused here instead of letting the kernel clamp
/// it silently.
#[derive(Clone, Copy, Debug)]
pub struct netemQueueRequest {
    pub interfaceIndex: u32,
    pub delayMicros: u32,
    pub jitterMicros: Option<u32>,
    pub lossPercent: Option<u8>,
    pub limitPackets: u32,
}
/// Creates a persistent Linux root netem qdisc with CREATE|EXCL and no REPLACE.
/// The native message carries no handle, so the kernel auto-assigns the root handle; discover it
/// through queueInfo records, because removal requires naming it exactly.
/// Native errors propagate; a late error/timeout does not prove the submitted operation was
/// unapplied. Requires caller-owned interface lifecycle, explicit removal and native
/// authorization for queue changes; no elevation, retry or rollback is attempted.
pub fn createNetemQueue(timeout: Duration, request: netemQueueRequest) -> io::Result<()> {
    let deadline = netemDeadline(timeout, request.interfaceIndex)?;
    if !netemFieldsValid(&request) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid netem request",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::queueChanges::createNetem(deadline, request)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "netem provider unavailable",
        ))
    }
}
fn netemFieldsValid(request: &netemQueueRequest) -> bool {
    request.limitPackets != 0
        && request.lossPercent.is_none_or(|loss| loss <= 100)
        && request
            .jitterMicros
            .is_none_or(|jitter| jitter <= netemJitterMicros)
}
/// Removes only the root qdisc whose native handle exactly matches the named handle and whose
/// native kind is "netem"; other foreign roots are refused natively. The interface index is part
/// of the native identity and cannot be omitted. Index/handle reuse or privileged replacement
/// still requires consumer synchronization; this is not a lifetime token.
pub fn removeNetemQueue(timeout: Duration, interfaceIndex: u32, handle: u32) -> io::Result<()> {
    let deadline = queueDeadline(timeout, interfaceIndex, handle)?;
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::queueChanges::removeNetem(deadline, interfaceIndex, handle)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = deadline;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "netem provider unavailable",
        ))
    }
}
fn netemDeadline(timeout: Duration, interfaceIndex: u32) -> io::Result<Instant> {
    if timeout.is_zero() || interfaceIndex == 0 || interfaceIndex > i32::MAX as u32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid netem interfaceIndex",
        ));
    }
    Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Invalid netem deadline"))
}
#[cfg(test)]
mod netemChecks {
    use super::*;
    fn validRequest() -> netemQueueRequest {
        netemQueueRequest {
            interfaceIndex: 1,
            delayMicros: 20_000,
            jitterMicros: Some(5_000),
            lossPercent: Some(10),
            limitPackets: 64,
        }
    }
    #[test]
    fn invalidNetemRequestsNeverSubmit() {
        for invalid in [
            netemQueueRequest {
                interfaceIndex: 0,
                ..validRequest()
            },
            netemQueueRequest {
                interfaceIndex: u32::MAX,
                ..validRequest()
            },
            netemQueueRequest {
                limitPackets: 0,
                ..validRequest()
            },
            netemQueueRequest {
                lossPercent: Some(101),
                ..validRequest()
            },
            netemQueueRequest {
                lossPercent: Some(u8::MAX),
                ..validRequest()
            },
            netemQueueRequest {
                jitterMicros: Some(netemJitterMicros + 1),
                ..validRequest()
            },
        ] {
            assert_eq!(
                createNetemQueue(Duration::from_secs(1), invalid)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        for timeout in [Duration::ZERO, Duration::MAX] {
            assert_eq!(
                createNetemQueue(timeout, validRequest())
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
            for (index, handle) in [
                (0, 0x20000),
                (u32::MAX, 0x20000),
                (1, 0),
                (1, 1),
                (1, 0xffff0000),
            ] {
                assert_eq!(
                    removeNetemQueue(timeout, index, handle).unwrap_err().kind(),
                    io::ErrorKind::InvalidInput
                );
            }
        }
    }
    #[test]
    fn netemFieldBoundsAreInclusive() {
        assert!(netemFieldsValid(&validRequest()));
        assert!(netemFieldsValid(&netemQueueRequest {
            delayMicros: 0,
            jitterMicros: None,
            lossPercent: None,
            ..validRequest()
        }));
        assert!(netemFieldsValid(&netemQueueRequest {
            jitterMicros: Some(netemJitterMicros),
            lossPercent: Some(100),
            ..validRequest()
        }));
        assert!(!netemFieldsValid(&netemQueueRequest {
            jitterMicros: Some(netemJitterMicros + 1),
            ..validRequest()
        }));
        assert!(!netemFieldsValid(&netemQueueRequest {
            lossPercent: Some(101),
            ..validRequest()
        }));
        assert!(!netemFieldsValid(&netemQueueRequest {
            limitPackets: 0,
            ..validRequest()
        }));
    }
}
