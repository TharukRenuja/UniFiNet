//! Process-local packet quota provider. The signed host owns configuration and approval.
#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
use super::packetDelay::{delayState, retainedPacket};
use crate::control::packetPacing::{packetPacing, packetPacingRelease};
use crate::control::{
    firewall::{endpointQuota, quotaUsage},
    flows::flowDirection,
    packetQuota::{packetQuotaDecision, packetQuotaState},
};
use block2::{DynBlock, RcBlock};
use dispatch2::{DispatchQueue, DispatchTime};
use objc2::rc::{Allocated, Retained, Weak};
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
    time::{Duration, Instant},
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
    delay: Mutex<delayState>,
    extensionStarted: AtomicBool,
    managedProvider: Option<String>,
}
impl macosPacketController {
    /// A strictly newer explicit policy starts fresh budgets; this is not recovery of old allowance.
    pub fn publish(&self, revision: u64, quotas: &[endpointQuota]) -> io::Result<()> {
        self.requireDirectAuthority()?;
        let state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("Packet quota state poisoned"))?;
        state.quota.publish(revision, quotas)?;
        self.delay
            .lock()
            .map_err(|_| io::Error::other("Packet delay state poisoned"))?
            .reset();
        Ok(())
    }
    /// Apply one newly committed reservation after acknowledged retirement of the previous scope.
    /// Zero allowances remain selected. Never retry a grant after uncertain native completion.
    pub fn publishLease(&self, lease: &crate::control::quotaLedger::quotaLease) -> io::Result<()> {
        self.requireDirectAuthority()?;
        let state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("Packet quota state poisoned"))?;
        state.quota.publishLease(lease)?;
        self.delay
            .lock()
            .map_err(|_| io::Error::other("Packet delay state poisoned"))?
            .reset();
        Ok(())
    }
    /// Fail closed at a same-or-newer nonzero revision; packets already allowed cannot be recalled.
    pub fn revoke(&self, revision: u64) -> io::Result<()> {
        self.requireDirectAuthority()?;
        let state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("Packet quota state poisoned"))?;
        state.quota.revoke(revision)?;
        self.delay
            .lock()
            .map_err(|_| io::Error::other("Packet delay state poisoned"))?
            .reset();
        Ok(())
    }
    /// Opt in to one bounded IP-packet byte rate for all quota-allowed packets.
    /// Reconfiguration drops queued packets without refunding reserved quota. Quota is charged
    /// before pacing admission, so capacity drops also consume allowance. This is not wire shaping.
    /// Managed controllers receive pacing through native preferences instead.
    pub fn configurePacing(
        &self,
        rateBytesPerSecond: u64,
        maxPackets: usize,
        maxBytes: u64,
        maxDelay: Duration,
    ) -> io::Result<()> {
        self.requireDirectAuthority()?;
        let _state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("Packet quota state poisoned"))?;
        self.delay
            .lock()
            .map_err(|_| io::Error::other("Packet delay state poisoned"))?
            .configure(rateBytesPerSecond, maxPackets, maxBytes, maxDelay)
    }
    /// Drop queued packets and return to immediate quota-only verdicts.
    pub fn disablePacing(&self) -> io::Result<()> {
        self.requireDirectAuthority()?;
        let _state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("Packet quota state poisoned"))?;
        let mut delay = self
            .delay
            .lock()
            .map_err(|_| io::Error::other("Packet delay state poisoned"))?;
        delay.reset();
        delay.queue = None;
        Ok(())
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
// NEProvider and NEPacket document thread-safe instances; our subclass ivars are mutex protected.
// This private bridge exposes only native delay/release operations, not a public Send provider.
pub(super) struct providerReference(Weak<packetQuotaProvider>);
unsafe impl Send for providerReference {}
unsafe impl Sync for providerReference {}
impl providerReference {
    fn load(&self) -> Option<Retained<packetQuotaProvider>> {
        self.0.load()
    }
}
impl Clone for providerReference {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}
fn armTimer(value: &'static macosPacketController, delay: &mut delayState) {
    let Some((generation, duration)) = delay.nextTimer() else {
        return;
    };
    let Ok(when) = DispatchTime::try_from(duration) else {
        delay.timerPending = false;
        delay.reset();
        return;
    };
    if DispatchQueue::main()
        .after(when, move || {
            boundary((), || {
                // Final provider release may run stopNative: drop it only after mutex guards.
                let native;
                let Ok(state) = value.state.lock() else {
                    return;
                };
                let Ok(mut delay) = value.delay.lock() else {
                    return;
                };
                let release = delay.release(&generation, Instant::now());
                let Some((provider, owner)) = delay.target.as_ref() else {
                    return;
                };
                native = provider.load();
                let Some(native) = native.as_ref() else {
                    delay.reset();
                    return;
                };
                if !state.running || !state.owns(owner) {
                    delay.reset();
                    return;
                }
                if let Some(packetPacingRelease::ready(packet)) = release {
                    // Reentrant callbacks try-lock and drop rather than deadlocking.
                    unsafe {
                        native.allowPacket(&packet.0);
                    }
                }
                armTimer(value, &mut delay);
            });
        })
        .is_err()
    {
        delay.timerPending = false;
        delay.reset();
    }
}

fn handler(owner: Arc<()>, provider: providerReference) -> RcBlock<packetHandler> {
    RcBlock::new(
        move |context: *mut NEFilterPacketContext,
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
                // Keep the provider alive until after callback locks are released.
                let Some(native) = provider.load() else {
                    return NEFilterPacketProviderVerdict::Drop;
                };
                let Ok(mut state) = value.state.try_lock() else {
                    return NEFilterPacketProviderVerdict::Drop;
                };
                // Native packet memory is valid only during this callback; no pointer is retained.
                let packet = unsafe { std::slice::from_raw_parts(bytes.cast::<u8>(), length) };
                match state.decide(&owner, direction, packet) {
                    packetQuotaDecision::allow => {
                        let Ok(mut delay) = value.delay.lock() else {
                            return NEFilterPacketProviderVerdict::Drop;
                        };
                        let Some(queue) = &mut delay.queue else {
                            return NEFilterPacketProviderVerdict::Allow;
                        };
                        let now = Instant::now();
                        if queue.canEnqueue(length as u64, now).is_err() || context.is_null() {
                            return NEFilterPacketProviderVerdict::Drop;
                        }
                        // Only the NEPacket is retained; the context and borrowed bytes never escape.
                        let packet =
                            retainedPacket(unsafe { native.delayCurrentPacket(&*context) });
                        if queue.enqueue(packet, length as u64, now).is_ok() {
                            delay.target = Some((provider.clone(), owner.clone()));
                            armTimer(value, &mut delay);
                        }
                        // Releasing a rejected retained packet drops it; a delayed context must
                        // still return Delay even if enqueue or timer submission failed.
                        NEFilterPacketProviderVerdict::Delay
                    }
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
                let block = handler(owner, providerReference(Weak::new(self)));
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
            if !state.owns(owner) {
                return;
            }
            let Ok(mut delay) = value.delay.lock() else {
                state.invalidate(owner);
                return;
            };
            let result = state.receivePrepared(owner, update, |update| {
                update
                    .pacing()
                    .map(|rate| {
                        packetPacing::new(
                            rate.rateBytesPerSecond(),
                            rate.maxPackets(),
                            rate.maxBytes(),
                            rate.maxDelay(),
                        )
                    })
                    .transpose()
            });
            match result {
                Ok(Some(queue)) => delay.replace(queue),
                Ok(None) => {}
                Err(_) => delay.replace(None),
            }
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
                if state.owns(&owner) {
                    state.stop(&owner);
                    if let Ok(mut delay) = value.delay.lock() {
                        delay.reset();
                    }
                }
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
/// registration for native preference delivery. App identity and persistent allowances
/// are not provided here. Direct callers may opt in to bounded pacing.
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
    registerController(
        providerState {
            quota,
            owner: None,
            running: false,
            lastRecord: None,
        },
        None,
    )
}
/// Start inactive with independently trusted reservation epoch/revision. Old leases are burned.
/// The host must durably reserve a newer lease before publishLease; registration grants nothing.
pub fn registerMacosReservedPacketProvider(
    epoch: [u8; 16],
    revisionFloor: u64,
) -> io::Result<&'static macosPacketController> {
    let quota = packetQuotaState::forLedger(epoch, revisionFloor)?;
    registerController(
        providerState {
            quota,
            owner: None,
            running: false,
            lastRecord: None,
        },
        None,
    )
}
/// Register inactive with trusted ledger selectors, revision and non-refundable remaining budget.
/// Revoke/retire the current lease before publishing another; durable authority is host-owned.
pub fn registerMacosLedgerPacketProvider(
    ledger: &crate::control::quotaLedger::quotaLedger,
) -> io::Result<&'static macosPacketController> {
    let quota = packetQuotaState::fromLedger(ledger)?;
    registerController(
        providerState {
            quota,
            owner: None,
            running: false,
            lastRecord: None,
        },
        None,
    )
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
    registerController(
        providerState::managed(revisionFloor),
        Some(expectedProvider.to_owned()),
    )
}
fn registerController(
    state: providerState,
    managedProvider: Option<String>,
) -> io::Result<&'static macosPacketController> {
    MainThreadMarker::new().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Register packet provider on the main thread",
        )
    })?;
    super::claimPacketProviderMode()?;
    controller
        .set(macosPacketController {
            state: Mutex::new(state),
            delay: Mutex::new(delayState::new()),
            extensionStarted: AtomicBool::new(false),
            managedProvider,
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
