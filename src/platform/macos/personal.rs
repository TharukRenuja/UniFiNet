//! App-owned Personal VPN load/status and explicit connection requests; no preference writes.
#![allow(non_snake_case, non_camel_case_types)]
#[cfg(not(target_os = "macos"))]
use crate::control::vpn::macosPersonalVpnError;
use crate::control::vpn::macosPersonalVpnStatus;
#[cfg(target_os = "macos")]
use objc2::{MainThreadMarker, rc::Retained};
#[cfg(target_os = "macos")]
use objc2_foundation::NSError;
#[cfg(target_os = "macos")]
use objc2_network_extension::NEVPNManager;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
};
#[cfg(target_os = "macos")]
use std::{io, sync::Arc};
#[cfg(target_os = "macos")]
#[non_exhaustive]
pub enum macosPersonalVpnError {
    load { error: Retained<NSError> },
    start { error: Retained<NSError> },
    missingConfiguration,
    callbackFailure,
}
#[cfg(target_os = "macos")]
impl std::fmt::Debug for macosPersonalVpnError {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output
            .debug_struct("macosPersonalVpnError")
            .field(
                "stage",
                &match self {
                    Self::load { .. } => "load",
                    Self::start { .. } => "start",
                    Self::missingConfiguration => "configuration",
                    Self::callbackFailure => "callback",
                },
            )
            .finish_non_exhaustive()
    }
}
#[derive(Clone, Copy)]
pub(crate) enum operation {
    read,
    start,
    stop,
}
fn apply(
    action: operation,
    configured: bool,
    start: impl FnOnce() -> Result<(), macosPersonalVpnError>,
    stop: impl FnOnce(),
) -> Result<(), macosPersonalVpnError> {
    match action {
        operation::read => Ok(()),
        _ if !configured => Err(macosPersonalVpnError::missingConfiguration),
        operation::start => start(),
        operation::stop => {
            stop();
            Ok(())
        }
    }
}
#[allow(non_upper_case_globals)]
static busy: AtomicBool = AtomicBool::new(false);
type completion = Box<dyn FnOnce(Result<macosPersonalVpnStatus, macosPersonalVpnError>) + Send>;
struct requestState {
    completion: Mutex<Option<completion>>,
    released: AtomicBool,
    submitted: AtomicBool,
    loaded: AtomicBool,
}
impl requestState {
    fn new(completion: completion) -> Self {
        Self {
            completion: Mutex::new(Some(completion)),
            released: AtomicBool::new(false),
            submitted: AtomicBool::new(false),
            loaded: AtomicBool::new(false),
        }
    }
    fn release(&self) {
        if !self.released.swap(true, Ordering::AcqRel) {
            busy.store(false, Ordering::Release);
        }
    }
    fn finish(&self, result: Result<macosPersonalVpnStatus, macosPersonalVpnError>) {
        let callback = self
            .completion
            .lock()
            .ok()
            .and_then(|mut value| value.take());
        if let Some(callback) = callback {
            self.release();
            contain(|| callback(result));
        }
    }
}
impl Drop for requestState {
    fn drop(&mut self) {
        if !self.submitted.load(Ordering::Acquire) {
            self.release();
        }
        // The native block can release captures without calling completion.
        let callback = self
            .completion
            .get_mut()
            .unwrap_or_else(|error| error.into_inner())
            .take();
        contain(|| drop(callback));
    }
}
fn contain(action: impl FnOnce()) -> bool {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(action)) {
        Ok(()) => true,
        Err(payload) => {
            std::mem::forget(payload);
            false
        }
    }
}
#[cfg(target_os = "macos")]
pub(crate) fn request(
    action: operation,
    callback: impl FnOnce(Result<macosPersonalVpnStatus, macosPersonalVpnError>) + Send + 'static,
) -> io::Result<()> {
    MainThreadMarker::new().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Read Personal VPN preferences on the main thread",
        )
    })?;
    busy.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .map_err(|_| {
            io::Error::new(io::ErrorKind::WouldBlock, "Personal VPN load still pending")
        })?;
    let state = Arc::new(requestState::new(Box::new(callback)));
    let callbackState = Arc::clone(&state);
    let block = block2::RcBlock::new(move |error: *mut NSError| {
        if callbackState.loaded.swap(true, Ordering::AcqRel) {
            return;
        }
        if !contain(|| {
            // NSError is valid through native completion; retain before returning it.
            if let Some(error) = unsafe { Retained::retain(error) } {
                callbackState.finish(Err(macosPersonalVpnError::load { error }));
            } else {
                let manager = unsafe { NEVPNManager::sharedManager() };
                let configured = unsafe { manager.protocolConfiguration().is_some() };
                let connection = unsafe { manager.connection() };
                let accepted = apply(
                    action,
                    configured,
                    || {
                        unsafe { connection.startVPNTunnelAndReturnError() }
                            .map_err(|error| macosPersonalVpnError::start { error })
                    },
                    || unsafe { connection.stopVPNTunnel() },
                );
                if let Err(error) = accepted {
                    callbackState.finish(Err(error));
                    return;
                }
                let result = unsafe {
                    macosPersonalVpnStatus {
                        configured,
                        enabled: manager.isEnabled(),
                        onDemandEnabled: manager.isOnDemandEnabled(),
                        nativeStatus: connection.status().0,
                    }
                };
                callbackState.finish(Ok(result));
            }
        }) {
            callbackState.finish(Err(macosPersonalVpnError::callbackFailure));
        }
    });
    let manager = unsafe { NEVPNManager::sharedManager() };
    state.submitted.store(true, Ordering::Release);
    unsafe {
        manager.loadFromPreferencesWithCompletionHandler(&block);
    }
    Ok(())
}
#[cfg(test)]
mod checks {
    use super::*;
    use std::sync::{Arc, atomic::AtomicUsize};
    #[test]
    fn controlRequiresConfigurationAndNeverFallsBackOrRetries() {
        use std::cell::Cell;
        let starts = Cell::new(0);
        let stops = Cell::new(0);
        for action in [operation::start, operation::stop] {
            assert!(matches!(
                apply(
                    action,
                    false,
                    || {
                        starts.set(starts.get() + 1);
                        Ok(())
                    },
                    || stops.set(stops.get() + 1)
                ),
                Err(macosPersonalVpnError::missingConfiguration)
            ));
        }
        apply(
            operation::read,
            false,
            || panic!("read started tunnel"),
            || panic!("read stopped tunnel"),
        )
        .unwrap();
        assert_eq!((starts.get(), stops.get()), (0, 0));
        assert!(matches!(
            apply(
                operation::start,
                true,
                || {
                    starts.set(starts.get() + 1);
                    Err(macosPersonalVpnError::callbackFailure)
                },
                || panic!("start failure fell back to stop")
            ),
            Err(macosPersonalVpnError::callbackFailure)
        ));
        apply(
            operation::start,
            true,
            || {
                starts.set(starts.get() + 1);
                Ok(())
            },
            || panic!("unexpected stop"),
        )
        .unwrap();
        apply(
            operation::stop,
            true,
            || panic!("unexpected start"),
            || stops.set(stops.get() + 1),
        )
        .unwrap();
        assert_eq!((starts.get(), stops.get()), (2, 1));
    }
    #[test]
    fn callbackOwnershipAndPanicContainment() {
        busy.store(true, Ordering::Release);
        let calls = Arc::new(AtomicUsize::new(0));
        let captured = Arc::clone(&calls);
        let state = requestState::new(Box::new(move |_| {
            captured.fetch_add(1, Ordering::Relaxed);
            assert!(!busy.swap(true, Ordering::AcqRel));
        }));
        assert!(!state.loaded.swap(true, Ordering::AcqRel));
        assert!(state.loaded.swap(true, Ordering::AcqRel));
        state.finish(Err(macosPersonalVpnError::callbackFailure));
        state.finish(Err(macosPersonalVpnError::callbackFailure));
        drop(state);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert!(
            busy.load(Ordering::Acquire),
            "old completion released a newer request"
        );
        let state = requestState::new(Box::new(|_| panic!("callback fixture")));
        state.finish(Err(macosPersonalVpnError::callbackFailure));
        assert!(!busy.load(Ordering::Acquire));
        struct panicDrop;
        impl Drop for panicDrop {
            fn drop(&mut self) {
                panic!("capture fixture");
            }
        }
        let capture = panicDrop;
        busy.store(true, Ordering::Release);
        let state = requestState::new(Box::new(move |_| drop(capture)));
        state.submitted.store(true, Ordering::Release);
        drop(state);
        assert!(
            busy.load(Ordering::Acquire),
            "unknown native work must remain blocked"
        );
        busy.store(false, Ordering::Release);
    }
}
