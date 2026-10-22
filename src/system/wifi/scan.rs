//! Shared async scan orchestration; native evidence and execution limits stay explicit.
#![allow(non_snake_case, non_camel_case_types)]
use super::{
    macosScanReceipt, networkManagerScanObservation, radioDeadline, wifiScanTarget,
    windowsScanObservation,
};
#[cfg(any(test, windows, target_os = "macos"))]
use std::time::Instant;
use std::{io, time::Duration};
/// Native scan evidence, not a uniform causal completion or fresh-cache guarantee.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum wifiScanObservation {
    networkManager(networkManagerScanObservation),
    windowsNative(windowsScanObservation),
    coreWlan(macosScanReceipt),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum wifiScanDispatchError {
    /// Blocking-pool work expired before entering the native operation.
    queueDeadlineExpired,
    /// Worker join failed; native RF/cleanup outcome is unknown. No panic payload retained.
    workerFailed,
    /// Thread impersonation cannot be transferred implicitly to a pool worker.
    impersonatedThread,
    /// Thread identity could not be verified, so native execution was refused.
    threadIdentityQueryFailed { nativeOsError: i32 },
}
impl std::fmt::Display for wifiScanDispatchError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::queueDeadlineExpired => "Scan work expired before native execution",
            Self::workerFailed => "Scan worker failed; native outcome is unknown",
            Self::impersonatedThread => {
                "Impersonated thread cannot dispatch a process-scope scan worker"
            }
            Self::threadIdentityQueryFailed { .. } => {
                "Native scan thread identity could not be verified"
            }
        })
    }
}
impl std::error::Error for wifiScanDispatchError {}
fn validateDispatchTarget(target: &wifiScanTarget) -> io::Result<()> {
    let valid = match target {
        wifiScanTarget::networkManager {
            nativeOwner,
            nativeDevicePath,
        } => nativeOwner.len() <= 255 && nativeDevicePath.len() <= 1024,
        wifiScanTarget::windowsNative {
            nativeInterfaceGuid,
        } => nativeInterfaceGuid.len() <= 36,
        wifiScanTarget::coreWlan { interfaceName } => {
            interfaceName.encode_utf16().take(256).count() <= 255
        }
    };
    if valid {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Scan target exceeds native copy limits",
        ))
    }
}
#[cfg(any(test, windows, target_os = "macos"))]
#[derive(Clone, Copy)]
#[repr(u8)]
enum dispatchState {
    queued,
    started,
    stopped,
}
#[cfg(any(test, windows, target_os = "macos"))]
struct queuedAbort {
    task: tokio::task::AbortHandle,
    state: std::sync::Arc<std::sync::atomic::AtomicU8>,
}
#[cfg(any(test, windows, target_os = "macos"))]
impl Drop for queuedAbort {
    fn drop(&mut self) {
        let _ = self.state.compare_exchange(
            dispatchState::queued as u8,
            dispatchState::stopped as u8,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        );
        self.task.abort();
    }
}
#[cfg(any(test, windows, target_os = "macos"))]
async fn runBlockingScan(
    deadline: Instant,
    operation: impl FnOnce(Instant) -> io::Result<wifiScanObservation> + Send + 'static,
) -> io::Result<wifiScanObservation> {
    use std::sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    };
    let state = Arc::new(AtomicU8::new(dispatchState::queued as u8));
    let workerState = state.clone();
    let expired = || {
        io::Error::new(
            io::ErrorKind::TimedOut,
            wifiScanDispatchError::queueDeadlineExpired,
        )
    };
    let mut task = tokio::task::spawn_blocking(move || {
        if workerState
            .compare_exchange(
                dispatchState::queued as u8,
                dispatchState::started as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
            || crate::system::timeout::remaining(deadline).is_err()
        {
            return Err(expired());
        }
        operation(deadline)
    });
    let abortOnDrop = queuedAbort {
        task: task.abort_handle(),
        state: state.clone(),
    };
    let joined =
        match tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), &mut task).await {
            Ok(joined) => joined,
            Err(_)
                if state
                    .compare_exchange(
                        dispatchState::queued as u8,
                        dispatchState::stopped as u8,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok() =>
            {
                return Err(expired());
            }
            // A native call already owns execution; preserve its eventual outcome and cleanup.
            Err(_) => task.await,
        };
    let result = joined.map_err(|_| io::Error::other(wifiScanDispatchError::workerFailed))?;
    drop(abortOnDrop);
    result
}
/// Request one scan and await provider-specific native evidence. Uses caller-owned Tokio
/// runtime/time; Linux is async D-Bus, Windows/macOS use its blocking pool. Native errors
/// keep their original typed causes. No fallback, retry, cache query or identity copying
/// beyond provider receipts. Foreign provider targets return Unsupported.
///
/// The original monotonic budget includes pool queueing and native cleanup. Native calls
/// are cooperative and can outlast it; caller rescheduling/join delivery adds latency and
/// does not erase a valid native result. A timer stops work still queued at expiry; once
/// started, no outer hard timeout pretends to cancel RF work.
/// Dropping requests abort of queued jobs; it cannot retract a request already starting.
/// Started blocking jobs keep running and
/// their results/cleanup diagnostics are discarded. Keep it alive to retain those results.
/// Run in the ordinary-user process, not a privileged broker relying on impersonation.
/// Windows rejects caller/worker thread tokens; other thread-local scope is not propagated.
/// Host owns concurrency, blocking-pool limits and runtime shutdown (which can wait on
/// uninterruptible native work). No private runtime/global worker registry is created.
pub async fn requestWifiScanAndWait(
    timeout: Duration,
    target: &wifiScanTarget,
) -> io::Result<wifiScanObservation> {
    let deadline = radioDeadline(timeout)?;
    validateDispatchTarget(target)?;
    match target {
        wifiScanTarget::networkManager {
            nativeOwner,
            nativeDevicePath,
        } => {
            #[cfg(target_os = "linux")]
            {
                crate::platform::linux::scan::requestAndWait(
                    deadline,
                    nativeOwner,
                    nativeDevicePath,
                )
                .await
                .map(wifiScanObservation::networkManager)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (deadline, nativeOwner, nativeDevicePath);
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "NetworkManager scan observation requires Linux",
                ))
            }
        }
        wifiScanTarget::windowsNative {
            nativeInterfaceGuid,
        } => {
            #[cfg(windows)]
            {
                crate::platform::windows::identity::requireProcessThreadIdentity()?;
                let guid = nativeInterfaceGuid.clone();
                runBlockingScan(deadline, move |deadline| {
                    crate::platform::windows::identity::requireProcessThreadIdentity()?;
                    crate::platform::windows::wifi::requestScanAndWait(deadline, &guid)
                        .map(wifiScanObservation::windowsNative)
                })
                .await
            }
            #[cfg(not(windows))]
            {
                let _ = (deadline, nativeInterfaceGuid);
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Native Wi-Fi scan observation requires Windows",
                ))
            }
        }
        wifiScanTarget::coreWlan { interfaceName } => {
            #[cfg(target_os = "macos")]
            {
                let name = interfaceName.clone();
                runBlockingScan(deadline, move |deadline| {
                    crate::platform::macos::wifi::requestScan(deadline, &name)
                        .map(wifiScanObservation::coreWlan)
                })
                .await
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = (deadline, interfaceName);
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "CoreWLAN scan observation requires macOS",
                ))
            }
        }
    }
}
#[cfg(test)]
#[path = "../../../tests/support/scan-dispatch.rs"]
mod checks;
