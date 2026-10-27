//! Process-local packet quota provider. The signed host owns configuration and approval.
#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
use crate::control::{
    firewall::{endpointQuota, quotaUsage},
    flows::flowDirection,
    packetQuota::{packetQuotaDecision, packetQuotaState},
};
use block2::{DynBlock, RcBlock};
use objc2::rc::{Allocated, Retained};
use objc2::runtime::AnyObject;
use objc2::{ClassType, DefinedClass, MainThreadMarker, define_class, msg_send};
use objc2_foundation::{
    NSDictionary, NSError, NSKeyValueChangeKey, NSKeyValueObservingOptions,
    NSObjectNSKeyValueObserverRegistration, NSObjectProtocol, NSString, ns_string,
};
use objc2_network_extension::{
    NEFilterPacketContext, NEFilterPacketProvider, NEFilterPacketProviderVerdict, NEProvider,
    NEProviderStopReason, NETrafficDirection,
};
use std::{
    ffi::c_void,
    io,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

// NetworkExtension's handler typedef is omitted by objc2-network-extension 0.3.2.
type packetHandler = dyn Fn(
    *mut NEFilterPacketContext,
    *mut c_void,
    NETrafficDirection,
    *const c_void,
    usize,
) -> NEFilterPacketProviderVerdict;
static controller: OnceLock<macosPacketController> = OnceLock::new();
use super::packetState::providerState;
/// In-process authority only. Authenticate the host before publishing a fresh allowance.
/// Counters measure presented IP packet bytes, not delivered payload or physical wire bytes.
pub struct macosPacketController {
    state: Mutex<providerState>,
    extensionStarted: AtomicBool,
    managedProvider: Option<String>,
}
impl macosPacketController {
    /// A strictly newer explicit policy starts fresh budgets; this is not recovery of old allowance.
    pub fn publish(&self, revision: u64, quotas: &[endpointQuota]) -> io::Result<()> {
        self.requireDirectAuthority()?;
        self.state
            .lock()
            .map_err(|_| io::Error::other("Packet quota state poisoned"))?
            .quota
            .publish(revision, quotas)
    }
    /// Fail closed at a same-or-newer nonzero revision; packets already allowed cannot be recalled.
    pub fn revoke(&self, revision: u64) -> io::Result<()> {
        self.requireDirectAuthority()?;
        self.state
            .lock()
            .map_err(|_| io::Error::other("Packet quota state poisoned"))?
            .quota
            .revoke(revision)
    }
    fn requireDirectAuthority(&self) -> io::Result<()> {
        if self.managedProvider.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Managed packet policy requires native preferences",
            ));
        }
        Ok(())
    }
    pub fn usage(&self) -> io::Result<Vec<quotaUsage>> {
        self.state
            .lock()
            .map_err(|_| io::Error::other("Packet quota state poisoned"))?
            .quota
            .usage()
    }
}
fn boundary<T>(fallback: T, action: impl FnOnce() -> T) -> T {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(action)) {
        Ok(value) => value,
        Err(payload) => {
            std::mem::forget(payload);
            fallback
        }
    }
}
fn decodeDirection(direction: NETrafficDirection) -> Option<flowDirection> {
    match direction {
        NETrafficDirection::Inbound => Some(flowDirection::inbound),
        NETrafficDirection::Outbound => Some(flowDirection::outbound),
        _ => None,
    }
}
fn validPacketPointer(bytes: *const c_void, length: usize) -> bool {
    // IPv6 jumbograms are unsupported; reject before constructing a borrowed slice.
    !bytes.is_null() && (20..=65_575).contains(&length)
}
fn handler(owner: Arc<()>) -> RcBlock<packetHandler> {
    RcBlock::new(
        move |_context: *mut NEFilterPacketContext,
              _interface: *mut c_void,
              direction: NETrafficDirection,
              bytes: *const c_void,
              length: usize| {
            boundary(NEFilterPacketProviderVerdict::Drop, || {
                if !validPacketPointer(bytes, length) {
                    return NEFilterPacketProviderVerdict::Drop;
                }
                let Some(direction) = decodeDirection(direction) else {
                    return NEFilterPacketProviderVerdict::Drop;
                };
                let Some(value) = controller.get() else {
                    return NEFilterPacketProviderVerdict::Drop;
                };
                let Ok(mut state) = value.state.lock() else {
                    return NEFilterPacketProviderVerdict::Drop;
                };
                // Native packet memory is valid only during this callback; no pointer is retained.
                let packet = unsafe { std::slice::from_raw_parts(bytes.cast::<u8>(), length) };
                match state.decide(&owner, direction, packet) {
                    packetQuotaDecision::allow => NEFilterPacketProviderVerdict::Allow,
                    packetQuotaDecision::drop => NEFilterPacketProviderVerdict::Drop,
                }
            })
        },
    )
}
struct providerInstance {
    owner: Mutex<Arc<()>>,
    observing: Mutex<bool>,
}
define_class!(
    #[unsafe(super = NEFilterPacketProvider)]
    #[name = "unifinetPacketQuotaProvider"]
    #[ivars = providerInstance]
    struct packetQuotaProvider;
    unsafe impl NSObjectProtocol for packetQuotaProvider {}
    impl packetQuotaProvider {
        #[unsafe(method_id(init))]
        fn init(this: Allocated<Self>) -> Retained<Self> {
            let this = this.set_ivars(providerInstance { owner: Mutex::new(Arc::new(())), observing: Mutex::new(false) });
            unsafe { msg_send![super(this), init] }
        }
        #[unsafe(method(startFilterWithCompletionHandler:))]
        fn start(&self, completion: &DynBlock<dyn Fn(*mut NSError)>) {
            let claimed = std::cell::Cell::new(false);
            let started = boundary(false, || {
                let Some(value) = controller.get() else { return false; };
                let ownerGuard = self.ivars().owner.lock().unwrap_or_else(|error| error.into_inner());
                let owner = ownerGuard.clone();
                let Ok(mut state) = value.state.lock() else { return false; };
                if !state.begin(&owner) { return false; }
                claimed.set(true);
                drop(state);
                if value.managedProvider.is_some() {
                    let mut observing = self.ivars().observing.lock().unwrap_or_else(|error| error.into_inner());
                    unsafe { self.addObserver_forKeyPath_options_context(self, ns_string!("filterConfiguration"), NSKeyValueObservingOptions::New, context()); }
                    *observing = true;
                    self.refreshManaged(&owner);
                    if !value.state.lock().ok().is_some_and(|state| state.quota.isActive()) { return false; }
                }
                let block = handler(owner);
                // The strong native property retains this heap block. Captures are thread safe;
                // block2 cannot express Send/Sync blocks. No provider reference cycle is created.
                unsafe { let _: () = msg_send![self, setPacketHandler: &*block]; }
                drop(ownerGuard);
                true
            });
            if started { completion.call((std::ptr::null_mut(),)); }
            else {
                if claimed.get() { boundary((), || self.stopNative()); }
                let error = unsafe { NSError::errorWithDomain_code_userInfo(ns_string!("org.unifinet.packet"), 1, None) };
                completion.call((Retained::as_ptr(&error).cast_mut(),));
            }
        }
        #[unsafe(method(observeValueForKeyPath:ofObject:change:context:))]
        fn configurationChanged(&self, keyPath: Option<&NSString>, object: Option<&AnyObject>, change: Option<&NSDictionary<NSKeyValueChangeKey, AnyObject>>, nativeContext: *mut c_void) {
            let ours: &AnyObject = self;
            if nativeContext == context() && object.is_some_and(|value| std::ptr::eq(value, ours)) && keyPath.is_some_and(|key| key.isEqualToString(ns_string!("filterConfiguration"))) {
                boundary((), || {
                    let owner = self.ivars().owner.lock().unwrap_or_else(|error| error.into_inner());
                    self.refreshManaged(&owner);
                });
            } else { unsafe { let _: () = msg_send![super(self), observeValueForKeyPath: keyPath, ofObject: object, change: change, context: nativeContext]; } }
        }
        #[unsafe(method(stopFilterWithReason:completionHandler:))]
        fn stop(&self, _reason: NEProviderStopReason, completion: &DynBlock<dyn Fn()>) {
            boundary((), || self.stopNative());
            completion.call(());
        }
    }
);
static policyContext: AtomicBool = AtomicBool::new(false);
fn context() -> *mut c_void {
    (&policyContext as *const AtomicBool).cast_mut().cast()
}
impl packetQuotaProvider {
    fn refreshManaged(&self, owner: &Arc<()>) {
        let Some(value) = controller.get() else {
            return;
        };
        let Some(expected) = &value.managedProvider else {
            return;
        };
        let update = boundary(
            Err(io::Error::other("Packet configuration callback failed")),
            || {
                let configuration = unsafe { self.filterConfiguration() };
                super::packetPolicy::read(&configuration, expected)
            },
        );
        if let Ok(mut state) = value.state.lock() {
            let _ = state.receive(owner, update);
        }
    }
    fn stopNative(&self) {
        // Invalidate before clearing the property so racing or retained old callbacks drop.
        let mut owner = self
            .ivars()
            .owner
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(value) = controller.get() {
            if let Ok(mut state) = value.state.lock() {
                state.stop(&owner);
            }
        }
        let mut observing = self
            .ivars()
            .observing
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if *observing {
            unsafe {
                self.removeObserver_forKeyPath_context(
                    self,
                    ns_string!("filterConfiguration"),
                    context(),
                );
            }
            *observing = false;
        }
        *owner = Arc::new(());
        unsafe {
            let _: () = msg_send![self, setPacketHandler: Option::<&DynBlock<packetHandler>>::None];
        }
    }
}
impl Drop for packetQuotaProvider {
    fn drop(&mut self) {
        boundary((), || self.stopNative());
    }
}
/// Register once on the main thread before starting the signed system extension.
/// Set the signed bundle's NEProviderClasses filter-packet entry to unifinetPacketQuotaProvider.
/// This installs no configuration and enables no packet filtering by itself. Use managed
/// registration for native preference delivery. App identity, persistent allowances and
/// delayed-packet rate shaping are not provided here.
pub fn registerMacosPacketProvider(
    revision: u64,
    quotas: &[endpointQuota],
) -> io::Result<&'static macosPacketController> {
    MainThreadMarker::new().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Register packet provider on the main thread",
        )
    })?;
    let quota = packetQuotaState::new();
    quota.publish(revision, quotas)?;
    super::claimPacketProviderMode()?;
    controller
        .set(macosPacketController {
            state: Mutex::new(providerState {
                quota,
                owner: None,
                running: false,
                lastRecord: None,
            }),
            extensionStarted: AtomicBool::new(false),
            managedProvider: None,
        })
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Packet provider already registered",
            )
        })?;
    let _ = packetQuotaProvider::class();
    Ok(controller.get().expect("registered packet provider"))
}
/// Register a packet-only preference authority with an independently trusted revision floor.
/// A process restart must obtain its floor from the host; configuration bytes alone are not freshness evidence.
pub fn registerMacosManagedPacketProvider(
    expectedProvider: &str,
    revisionFloor: u64,
) -> io::Result<&'static macosPacketController> {
    MainThreadMarker::new().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Register packet provider on the main thread",
        )
    })?;
    crate::control::filter::validateBundleIdentifier(expectedProvider)?;
    let bundle = objc2_foundation::NSBundle::mainBundle()
        .bundleIdentifier()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Missing packet provider bundle identifier",
            )
        })?;
    if bundle.length() > 255 || bundle.to_string() != expectedProvider {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Packet provider bundle identity mismatch",
        ));
    }
    super::claimPacketProviderMode()?;
    controller
        .set(macosPacketController {
            state: Mutex::new(providerState::managed(revisionFloor)),
            extensionStarted: AtomicBool::new(false),
            managedProvider: Some(expectedProvider.to_owned()),
        })
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Packet provider already registered",
            )
        })?;
    let _ = packetQuotaProvider::class();
    Ok(controller.get().expect("registered packet provider"))
}
/// Enter Apple's extension mode once; host activation and its native run loop remain caller owned.
pub fn startMacosPacketExtension() -> io::Result<()> {
    MainThreadMarker::new().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Start packet provider on the main thread",
        )
    })?;
    let value = controller.get().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotConnected,
            "Register packet provider first",
        )
    })?;
    if value.extensionStarted.swap(true, Ordering::AcqRel) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "System-extension mode already submitted",
        ));
    }
    unsafe {
        NEProvider::startSystemExtensionMode();
    }
    Ok(())
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn nativeSuperclassAndDirections() {
        assert_eq!(
            packetQuotaProvider::class().superclass(),
            Some(NEFilterPacketProvider::class())
        );
        assert_eq!(decodeDirection(NETrafficDirection::Any), None);
        assert_eq!(
            decodeDirection(NETrafficDirection::Outbound),
            Some(flowDirection::outbound)
        );
        assert!(!validPacketPointer(std::ptr::null(), 20));
        let byte = 0u8;
        let pointer = (&byte as *const u8).cast();
        assert!(!validPacketPointer(pointer, 19));
        assert!(!validPacketPointer(pointer, 65_576));
        assert!(validPacketPointer(pointer, 65_575));
    }
    #[test]
    fn callbackPanicDrops() {
        assert_eq!(
            boundary(NEFilterPacketProviderVerdict::Drop, || panic!(
                "controlled packet callback failure"
            )),
            NEFilterPacketProviderVerdict::Drop
        );
    }
}
