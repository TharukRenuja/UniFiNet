//! Native load-before-change/save chain; no app activation or authorization flow.
#![allow(non_snake_case, non_camel_case_types)]
use crate::control::filter::macosFilterChange;
#[cfg(feature = "macosPacket")]
use crate::control::packetFilter::macosPacketChange;
enum preferenceChange {
    socket(macosFilterChange),
    #[cfg(feature = "macosPacket")]
    packet(macosPacketChange),
}
impl preferenceChange {
    fn validate(&self) -> io::Result<()> {
        match self {
            Self::socket(change) => change.validate(),
            #[cfg(feature = "macosPacket")]
            Self::packet(change) => change.validate(),
        }
    }
}
use block2::RcBlock;
use objc2::{MainThreadMarker, rc::Retained};
use objc2_foundation::{NSError, NSString};
use objc2_network_extension::{NEFilterManager, NEFilterProviderConfiguration};
use std::{
    fmt, io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
#[allow(non_upper_case_globals)]
static busy: AtomicBool = AtomicBool::new(false);
/// Native errors are retained unchanged; inspect explicitly. Debug never formats userInfo.
#[non_exhaustive]
pub enum macosFilterPreferenceError {
    load { error: Retained<NSError> },
    ownershipMismatch,
    policyRejected,
    save { error: Retained<NSError> },
    remove { error: Retained<NSError> },
    callbackFailure,
}
impl fmt::Debug for macosFilterPreferenceError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        let stage = match self {
            Self::load { .. } => "load",
            Self::ownershipMismatch => "ownership",
            Self::policyRejected => "policy",
            Self::save { .. } => "save",
            Self::remove { .. } => "remove",
            Self::callbackFailure => "callback",
        };
        output
            .debug_struct("macosFilterPreferenceError")
            .field("stage", &stage)
            .finish_non_exhaustive()
    }
}
type completion = Box<dyn FnOnce(Result<(), macosFilterPreferenceError>) + Send>;
struct requestState {
    completion: Mutex<Option<completion>>,
    released: AtomicBool,
    loaded: AtomicBool,
    submitted: AtomicBool,
}
impl requestState {
    fn release(&self) {
        if !self.released.swap(true, Ordering::AcqRel) {
            busy.store(false, Ordering::Release);
        }
    }
    fn finish(&self, result: Result<(), macosFilterPreferenceError>) {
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
        // No native acknowledgement means another change must not overlap unknown work.
        if !self.submitted.load(Ordering::Acquire) {
            self.release();
        }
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
fn nativeError(error: *mut NSError) -> Option<Retained<NSError>> {
    // Native completion owns a valid NSError for the duration of the callback.
    unsafe { Retained::retain(error) }
}
fn loaded(manager: &NEFilterManager, change: &preferenceChange, state: &Arc<requestState>) {
    let configuration = unsafe { manager.providerConfiguration() };
    let identifier = configuration
        .as_ref()
        .and_then(|value| unsafe { value.filterDataProviderBundleIdentifier() });
    let current = identifier
        .as_ref()
        .filter(|value| value.length() <= 255)
        .map(|value| value.to_string());
    let packet = configuration.as_ref().is_some_and(|value| unsafe {
        value.filterPackets() || value.filterPacketProviderBundleIdentifier().is_some()
    });
    let hasConfiguration = configuration.is_some() || unsafe { manager.isEnabled() };
    let admitted = match change {
        preferenceChange::socket(change) => {
            change.admits(current.as_deref(), hasConfiguration, packet)
        }
        #[cfg(feature = "macosPacket")]
        preferenceChange::packet(change) => {
            let packetIdentifier = configuration
                .as_ref()
                .and_then(|value| unsafe { value.filterPacketProviderBundleIdentifier() });
            let packetCurrent = packetIdentifier
                .as_ref()
                .filter(|value| value.length() <= 255)
                .map(|value| value.to_string());
            let socket = current.is_some()
                || configuration.as_ref().is_some_and(|value| unsafe {
                    value.filterSockets() || value.filterDataProviderBundleIdentifier().is_some()
                });
            change.admits(packetCurrent.as_deref(), hasConfiguration, socket)
        }
    };
    if !admitted {
        state.finish(Err(macosFilterPreferenceError::ownershipMismatch));
        return;
    }
    let removal = match change {
        preferenceChange::socket(change) => matches!(change, macosFilterChange::remove { .. }),
        #[cfg(feature = "macosPacket")]
        preferenceChange::packet(change) => matches!(change, macosPacketChange::remove { .. }),
    };
    match change {
        preferenceChange::socket(change) => match change {
            macosFilterChange::configure {
                providerBundleIdentifier,
                label,
                enabled,
            } => {
                let configuration = configuration
                    .unwrap_or_else(|| unsafe { NEFilterProviderConfiguration::new() });
                unsafe {
                    configuration.setFilterDataProviderBundleIdentifier(Some(&NSString::from_str(
                        providerBundleIdentifier,
                    )));
                    configuration.setFilterSockets(true);
                    configuration.setFilterPackets(false);
                    manager.setProviderConfiguration(Some(&configuration));
                    manager.setLocalizedDescription(Some(&NSString::from_str(label)));
                    manager.setEnabled(*enabled);
                }
            }
            macosFilterChange::publishPolicy { update, .. } => {
                let Some(configuration) = configuration else {
                    state.finish(Err(macosFilterPreferenceError::ownershipMismatch));
                    return;
                };
                if super::policy::write(&configuration, update).is_err() {
                    state.finish(Err(macosFilterPreferenceError::policyRejected));
                    return;
                }
                unsafe {
                    manager.setProviderConfiguration(Some(&configuration));
                }
            }
            macosFilterChange::setEnabled { enabled, .. } => unsafe {
                manager.setEnabled(*enabled)
            },
            macosFilterChange::remove { .. } => (),
        },
        #[cfg(feature = "macosPacket")]
        preferenceChange::packet(change) => match change {
            macosPacketChange::configure {
                providerBundleIdentifier,
                label,
                enabled,
            } => {
                let configuration = configuration
                    .unwrap_or_else(|| unsafe { NEFilterProviderConfiguration::new() });
                unsafe {
                    configuration.setFilterPacketProviderBundleIdentifier(Some(
                        &NSString::from_str(providerBundleIdentifier),
                    ));
                    configuration.setFilterPackets(true);
                    configuration.setFilterSockets(false);
                    manager.setProviderConfiguration(Some(&configuration));
                    manager.setLocalizedDescription(Some(&NSString::from_str(label)));
                    manager.setEnabled(*enabled);
                }
            }
            macosPacketChange::publishPolicy { update, .. } => {
                let Some(configuration) = configuration else {
                    state.finish(Err(macosFilterPreferenceError::ownershipMismatch));
                    return;
                };
                if super::packetPolicy::write(&configuration, update).is_err() {
                    state.finish(Err(macosFilterPreferenceError::policyRejected));
                    return;
                }
                unsafe {
                    manager.setProviderConfiguration(Some(&configuration));
                }
            }
            macosPacketChange::setEnabled { enabled, .. } => unsafe {
                manager.setEnabled(*enabled)
            },
            macosPacketChange::remove { .. } => (),
        },
    }
    let state = state.clone();
    let completion = RcBlock::new(move |error: *mut NSError| {
        if !contain(|| {
            state.finish(match nativeError(error) {
                Some(error) if removal => Err(macosFilterPreferenceError::remove { error }),
                Some(error) => Err(macosFilterPreferenceError::save { error }),
                None => Ok(()),
            });
        }) {
            state.finish(Err(macosFilterPreferenceError::callbackFailure));
        }
    });
    unsafe {
        if removal {
            manager.removeFromPreferencesWithCompletionHandler(&completion);
        } else {
            manager.saveToPreferencesWithCompletionHandler(&completion);
        }
    }
}
/// Submit one explicit preference change on the main thread of an authorized macOS10.15+ host.
/// Validates before native work; loads before every mutation. Concurrent wrapper requests return
/// WouldBlock. Host code must also serialize direct use of Apple's singleton manager.
/// Completion runs on Apple's main-thread callback path after save/remove acknowledgement;
/// success does not prove activation, provider readiness, enforcement or cleanup of existing flows.
/// Native completion has no hard deadline/cancellation. Keep the main run loop alive; do not
/// retry a timed-out host operation blindly. Missing native acknowledgement keeps this wrapper
/// busy even if native callback storage is released; recovery then requires host supervision. Approval can be required by native policy.
/// Rejects foreign/ambiguous and packet-filter configurations. Preserves other existing settings.
/// No completion on early Err. Once submitted, the callback/resource lifetime is native-owned.
/// Rust callback panics are contained; host panic hooks may still log. No service/bundle installed.
pub fn requestMacosFilterChange(
    change: macosFilterChange,
    completion: impl FnOnce(Result<(), macosFilterPreferenceError>) + Send + 'static,
) -> io::Result<()> {
    requestChange(preferenceChange::socket(change), completion)
}
/// Explicit packet-only preference mutation. Shares serialization and completion semantics with
/// requestMacosFilterChange; rejects socket, foreign and ambiguous configurations.
#[cfg(feature = "macosPacket")]
pub fn requestMacosPacketChange(
    change: macosPacketChange,
    completion: impl FnOnce(Result<(), macosFilterPreferenceError>) + Send + 'static,
) -> io::Result<()> {
    requestChange(preferenceChange::packet(change), completion)
}
fn requestChange(
    change: preferenceChange,
    completion: impl FnOnce(Result<(), macosFilterPreferenceError>) + Send + 'static,
) -> io::Result<()> {
    change.validate()?;
    MainThreadMarker::new().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Change filter preferences on the main thread",
        )
    })?;
    busy.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "Filter preference request still pending",
            )
        })?;
    let state = Arc::new(requestState {
        completion: Mutex::new(Some(Box::new(completion))),
        released: AtomicBool::new(false),
        loaded: AtomicBool::new(false),
        submitted: AtomicBool::new(false),
    });
    let manager = unsafe { NEFilterManager::sharedManager() };
    let callbackState = state.clone();
    let callback = RcBlock::new(move |error: *mut NSError| {
        let state = &callbackState;
        if state.loaded.swap(true, Ordering::AcqRel) {
            return;
        }
        if !contain(|| {
            if let Some(error) = nativeError(error) {
                state.finish(Err(macosFilterPreferenceError::load { error }));
            } else {
                let currentManager = unsafe { NEFilterManager::sharedManager() };
                loaded(&currentManager, &change, state);
            }
        }) {
            state.finish(Err(macosFilterPreferenceError::callbackFailure));
        }
    });
    state.submitted.store(true, Ordering::Release);
    unsafe {
        manager.loadFromPreferencesWithCompletionHandler(&callback);
    }
    Ok(())
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn completionAndUnacknowledgedDropKeepSerialOwnership() {
        assert!(!busy.swap(true, Ordering::AcqRel));
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = count.clone();
        let state = requestState {
            completion: Mutex::new(Some(Box::new(move |_| {
                assert!(!busy.load(Ordering::Acquire));
                observed.fetch_add(1, Ordering::Relaxed);
            }))),
            released: AtomicBool::new(false),
            loaded: AtomicBool::new(false),
            submitted: AtomicBool::new(false),
        };
        state.finish(Ok(()));
        state.finish(Ok(()));
        assert_eq!(count.load(Ordering::Relaxed), 1);
        busy.store(true, Ordering::Release);
        drop(state);
        assert!(busy.swap(false, Ordering::AcqRel));
        busy.store(true, Ordering::Release);
        let pending = requestState {
            completion: Mutex::new(None),
            released: AtomicBool::new(false),
            loaded: AtomicBool::new(false),
            submitted: AtomicBool::new(true),
        };
        drop(pending);
        assert!(busy.swap(false, Ordering::AcqRel));
        let panicked = requestState {
            completion: Mutex::new(Some(Box::new(|_| panic!("controlled completion panic")))),
            released: AtomicBool::new(false),
            loaded: AtomicBool::new(false),
            submitted: AtomicBool::new(true),
        };
        busy.store(true, Ordering::Release);
        panicked.finish(Ok(()));
        assert!(!busy.load(Ordering::Acquire));
    }
}
