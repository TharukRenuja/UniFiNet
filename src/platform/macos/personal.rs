//! App-owned Personal VPN load/status; no preferences mutation or tunnel control.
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
                    Self::callbackFailure => "callback",
                },
            )
            .finish_non_exhaustive()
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
pub fn request(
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
                let result = unsafe {
                    macosPersonalVpnStatus {
                        configured: manager.protocolConfiguration().is_some(),
                        enabled: manager.isEnabled(),
                        onDemandEnabled: manager.isOnDemandEnabled(),
                        nativeStatus: manager.connection().status().0,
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
