//! Process-local NetworkExtension provider lifecycle. The signed host owns activation and IPC.
#![allow(non_snake_case, non_camel_case_types)]
use crate::control::flows::{
    flowDecision, flowPolicy, flowPolicyState, macosFilterAction, macosFilterFallback,
};
use std::{io, sync::Arc};
struct providerState {
    policy: flowPolicyState,
    fallback: macosFilterFallback,
    activeProvider: Option<Arc<()>>,
}
impl providerState {
    fn new(policy: flowPolicy, fallback: macosFilterFallback) -> Self {
        let mut state = flowPolicyState::default();
        state
            .publish(policy)
            .expect("validated nonzero initial revision");
        Self {
            policy: state,
            fallback,
            activeProvider: None,
        }
    }
    fn start(&mut self, owner: &Arc<()>) -> io::Result<()> {
        if self.activeProvider.is_some() || self.policy.snapshot().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "Filter cannot start without fresh policy or while running",
            ));
        }
        self.activeProvider = Some(owner.clone());
        Ok(())
    }
    fn stop(&mut self, owner: &Arc<()>) {
        if !self.owns(owner) {
            return;
        }
        self.activeProvider = None;
        let revision = self.policy.revision();
        // A stopped provider cannot reuse its old policy on a later start.
        let _ = self.policy.revoke(revision);
    }
    fn owns(&self, owner: &Arc<()>) -> bool {
        self.activeProvider
            .as_ref()
            .is_some_and(|active| Arc::ptr_eq(active, owner))
    }
    fn decide(
        &self,
        owner: &Arc<()>,
        evaluate: impl FnOnce(&flowPolicy) -> flowDecision,
    ) -> macosFilterAction {
        if !self.owns(owner) {
            return macosFilterAction::drop;
        }
        let Some(policy) = self.policy.snapshot() else {
            return macosFilterAction::drop;
        };
        match evaluate(policy) {
            flowDecision::allow => macosFilterAction::allow,
            flowDecision::block { .. } => macosFilterAction::drop,
            flowDecision::insufficientEvidence => self.fallback.insufficientEvidence,
            flowDecision::outOfScope => self.fallback.outOfScope,
        }
    }
}
#[cfg(target_os = "macos")]
mod native {
    use super::*;
    use block2::DynBlock;
    use objc2::rc::{Allocated, Retained};
    use objc2::{ClassType, DefinedClass, MainThreadMarker, define_class, msg_send};
    use objc2_foundation::{NSError, NSObjectProtocol, ns_string};
    use objc2_network_extension::{
        NEFilterDataProvider, NEFilterFlow, NEFilterNewFlowVerdict, NEProvider,
        NEProviderStopReason,
    };
    use std::sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    };
    #[allow(non_upper_case_globals)]
    static controller: OnceLock<macosFilterController> = OnceLock::new();
    /// One explicit policy authority per provider process. No installation, prompts, IPC or persistence.
    /// Publish only after host authentication/authorization; this handle itself grants no authority.
    pub struct macosFilterController {
        state: Mutex<providerState>,
        extensionStarted: AtomicBool,
    }
    impl macosFilterController {
        /// Strict revision ordering is retained across stop/restart within this process only.
        pub fn publish(&self, policy: flowPolicy) -> io::Result<()> {
            self.state
                .lock()
                .map_err(|_| io::Error::other("Filter state poisoned"))?
                .policy
                .publish(policy)
        }
        /// Revocation makes subsequent callbacks drop. Already allowed flows are unaffected.
        pub fn revoke(&self, revision: u64) -> io::Result<()> {
            self.state
                .lock()
                .map_err(|_| io::Error::other("Filter state poisoned"))?
                .policy
                .revoke(revision)
        }
        pub fn isRunning(&self) -> io::Result<bool> {
            Ok(self
                .state
                .lock()
                .map_err(|_| io::Error::other("Filter state poisoned"))?
                .activeProvider
                .is_some())
        }
    }
    fn boundary<T>(fallback: T, action: impl FnOnce() -> T) -> T {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(action)) {
            Ok(value) => value,
            Err(payload) => {
                // A panic payload destructor may itself panic across the native callback boundary.
                std::mem::forget(payload);
                fallback
            }
        }
    }
    define_class!(
        #[unsafe(super = NEFilterDataProvider)]
        #[name = "unifinetSocketFilterProvider"]
        #[ivars = Arc<()>]
        struct socketFilterProvider;
        unsafe impl NSObjectProtocol for socketFilterProvider {}
        impl socketFilterProvider {
            #[unsafe(method_id(init))]
            fn init(this: Allocated<Self>) -> Retained<Self> {
                let this = this.set_ivars(Arc::new(()));
                unsafe { msg_send![super(this), init] }
            }
            #[unsafe(method(startFilterWithCompletionHandler:))]
            fn start(&self, completion: &DynBlock<dyn Fn(*mut NSError)>) {
                let ready = boundary(false, || {
                    controller.get().and_then(|value| value.state.try_lock().ok()).is_some_and(|mut state| state.start(self.ivars()).is_ok())
                });
                if ready { completion.call((std::ptr::null_mut(),)); }
                else {
                    let error = unsafe { NSError::errorWithDomain_code_userInfo(ns_string!("org.unifinet.filter"), 1, None) };
                    completion.call((Retained::as_ptr(&error).cast_mut(),));
                }
            }
            #[unsafe(method(stopFilterWithReason:completionHandler:))]
            fn stop(&self, reason: NEProviderStopReason, completion: &DynBlock<dyn Fn()>) {
                let _ = reason;
                boundary((), || {
                    if let Some(value) = controller.get() {
                        // Stop must serialize with publication; no I/O occurs while this lock is held.
                        if let Ok(mut state) = value.state.lock() { state.stop(self.ivars()); }
                    }
                });
                completion.call(());
            }
            #[unsafe(method_id(handleNewFlow:))]
            fn newFlow(&self, flow: &NEFilterFlow) -> Retained<NEFilterNewFlowVerdict> {
                let action = boundary(macosFilterAction::drop, || {
                    let Some(value) = controller.get() else { return macosFilterAction::drop; };
                    let Ok(state) = value.state.try_lock() else { return macosFilterAction::drop; };
                    state.decide(self.ivars(), |policy| super::super::filter::evaluate(policy, flow).decision)
                });
                match action {
                    macosFilterAction::allow => unsafe { NEFilterNewFlowVerdict::allowVerdict() },
                    macosFilterAction::drop => unsafe { NEFilterNewFlowVerdict::dropVerdict() },
                }
            }
        }
    );
    impl Drop for socketFilterProvider {
        fn drop(&mut self) {
            boundary((), || {
                if let Some(value) = controller.get() {
                    if let Ok(mut state) = value.state.lock() {
                        state.stop(self.ivars());
                    }
                }
            });
        }
    }
    #[cfg(test)]
    mod nativeChecks {
        use super::*;
        #[test]
        fn registeredClassHasTheNativeProviderSuperclass() {
            assert_eq!(
                socketFilterProvider::class().superclass(),
                Some(NEFilterDataProvider::class())
            );
        }
        #[test]
        fn callbackPanicBecomesDropDecision() {
            assert_eq!(
                boundary(macosFilterAction::drop, || panic!(
                    "controlled callback failure"
                )),
                macosFilterAction::drop
            );
        }
    }
    /// Register once on the main thread before entering system-extension mode. Configure the
    /// signed extension's NEProviderClasses filter-data entry as unifinetSocketFilterProvider.
    /// Initial policy must be trusted. The host owns fresh authenticated updates and its run loop.
    /// Registration creates no native filter configuration and starts no filtering by itself.
    pub fn registerMacosFilterProvider(
        policy: flowPolicy,
        fallback: macosFilterFallback,
    ) -> io::Result<&'static macosFilterController> {
        MainThreadMarker::new().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Register filter on the main thread",
            )
        })?;
        controller
            .set(macosFilterController {
                state: Mutex::new(providerState::new(policy, fallback)),
                extensionStarted: AtomicBool::new(false),
            })
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "Filter provider already registered",
                )
            })?;
        let _ = socketFilterProvider::class();
        Ok(controller.get().expect("registered provider"))
    }
    /// Enter Apple's system-extension mode on the main thread after registration. This does not
    /// activate/install a bundle or grant approval. The signed host must keep its native loop alive.
    /// Call exactly once during provider process startup; no automatic cleanup/install is performed.
    pub fn startMacosFilterExtension() -> io::Result<()> {
        MainThreadMarker::new().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Start filter on the main thread",
            )
        })?;
        if controller.get().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "Register filter policy first",
            ));
        }
        if controller
            .get()
            .expect("registered provider")
            .extensionStarted
            .swap(true, Ordering::AcqRel)
        {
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
}
#[cfg(target_os = "macos")]
pub use native::{macosFilterController, registerMacosFilterProvider, startMacosFilterExtension};
#[cfg(test)]
mod checks {
    use super::*;
    fn state() -> providerState {
        providerState::new(
            flowPolicy::new(1, &[]).unwrap(),
            macosFilterFallback {
                insufficientEvidence: macosFilterAction::drop,
                outOfScope: macosFilterAction::allow,
            },
        )
    }
    #[test]
    fn startStopRevocationAndFreshRegrant() {
        let mut state = state();
        let owner = Arc::new(());
        assert_eq!(
            state.decide(&owner, |_| panic!("inactive policy evaluated")),
            macosFilterAction::drop
        );
        state.start(&owner).unwrap();
        assert!(state.start(&owner).is_err());
        let foreign = Arc::new(());
        state.stop(&foreign);
        assert_eq!(
            state.decide(&foreign, |_| panic!("foreign owner evaluated")),
            macosFilterAction::drop
        );
        assert!(state.owns(&owner));
        assert_eq!(
            state.decide(&owner, |_| flowDecision::allow),
            macosFilterAction::allow
        );
        state.policy.revoke(1).unwrap();
        assert_eq!(
            state.decide(&owner, |_| panic!("revoked policy evaluated")),
            macosFilterAction::drop
        );
        state.stop(&owner);
        state.stop(&owner);
        assert!(state.start(&owner).is_err());
        assert!(
            state
                .policy
                .publish(flowPolicy::new(1, &[]).unwrap())
                .is_err()
        );
        state
            .policy
            .publish(flowPolicy::new(2, &[]).unwrap())
            .unwrap();
        let newer = Arc::new(());
        state.start(&newer).unwrap();
        state.stop(&owner);
        assert_eq!(
            state.decide(&newer, |_| flowDecision::allow),
            macosFilterAction::allow
        );
        assert_eq!(state.policy.revision(), 2);
    }
    #[test]
    fn fallbackIsExplicitAndNeverOverridesBlock() {
        let mut state = state();
        let owner = Arc::new(());
        state.start(&owner).unwrap();
        assert_eq!(
            state.decide(&owner, |_| flowDecision::insufficientEvidence),
            macosFilterAction::drop
        );
        assert_eq!(
            state.decide(&owner, |_| flowDecision::outOfScope),
            macosFilterAction::allow
        );
        state.fallback.insufficientEvidence = macosFilterAction::allow;
        assert_eq!(
            state.decide(&owner, |_| flowDecision::insufficientEvidence),
            macosFilterAction::allow
        );
        assert_eq!(
            state.decide(&owner, |_| flowDecision::block { ruleIndex: 0 }),
            macosFilterAction::drop
        );
    }
}
