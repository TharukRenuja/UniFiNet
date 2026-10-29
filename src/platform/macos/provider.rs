//! Process-local NetworkExtension provider lifecycle. The signed host owns activation and IPC.
#![allow(non_snake_case, non_camel_case_types)]
use crate::control::flows::{
    flowDecision, flowPolicy, flowPolicyState, macosFilterAction, macosFilterFallback,
    macosFilterPolicyUpdate,
};
use std::{io, sync::Arc};
struct providerState {
    policy: flowPolicyState,
    fallback: macosFilterFallback,
    activeProvider: Option<Arc<()>>,
    ready: bool,
    lastRecord: Option<Vec<u8>>,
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
            ready: false,
            lastRecord: None,
        }
    }
    fn managed(revisionFloor: u64) -> Self {
        let mut policy = flowPolicyState::default();
        if revisionFloor != 0 {
            policy
                .revoke(revisionFloor)
                .expect("nonzero initial watermark");
        }
        Self {
            policy,
            fallback: macosFilterFallback {
                insufficientEvidence: macosFilterAction::drop,
                outOfScope: macosFilterAction::drop,
            },
            activeProvider: None,
            ready: false,
            lastRecord: None,
        }
    }
    fn begin(&mut self, owner: &Arc<()>) -> io::Result<()> {
        if self.activeProvider.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Filter provider already active",
            ));
        }
        self.activeProvider = Some(owner.clone());
        self.ready = false;
        Ok(())
    }
    fn start(&mut self, owner: &Arc<()>) -> io::Result<()> {
        if self.policy.snapshot().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "Filter policy unavailable",
            ));
        }
        self.begin(owner)?;
        self.ready = true;
        Ok(())
    }
    fn finishStart(&mut self, owner: &Arc<()>) -> bool {
        if self.owns(owner) && self.policy.snapshot().is_some() {
            self.ready = true;
        }
        self.owns(owner) && self.ready
    }
    fn invalidate(&mut self, owner: &Arc<()>) {
        if self.owns(owner) {
            let revision = self.policy.revision();
            if revision != 0 {
                let _ = self.policy.revoke(revision);
            }
            self.lastRecord = None;
        }
    }
    fn receive(
        &mut self,
        owner: &Arc<()>,
        update: io::Result<(Vec<u8>, macosFilterPolicyUpdate)>,
    ) -> io::Result<()> {
        if !self.owns(owner) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "Foreign or inactive provider instance",
            ));
        }
        let result = update.and_then(|(record, update)| {
            match update {
                macosFilterPolicyUpdate::publish { policy, fallback } => {
                    if self.lastRecord.as_deref() == Some(record.as_slice())
                        && self.policy.snapshot().is_some()
                    {
                        return Ok(());
                    }
                    self.policy.publish(policy)?;
                    self.fallback = fallback;
                }
                macosFilterPolicyUpdate::revoke { revision } => self.policy.revoke(revision)?,
            }
            self.lastRecord = Some(record);
            Ok(())
        });
        if result.is_err() {
            self.invalidate(owner);
        }
        result
    }
    fn stop(&mut self, owner: &Arc<()>) {
        if !self.owns(owner) {
            return;
        }
        self.ready = false;
        self.lastRecord = None;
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
        if !self.owns(owner) || !self.ready {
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
    use objc2::runtime::AnyObject;
    use objc2::{ClassType, DefinedClass, MainThreadMarker, define_class, msg_send, sel};
    use objc2_foundation::{
        NSBundle, NSDictionary, NSError, NSKeyValueChangeKey, NSKeyValueObservingOptions,
        NSObjectNSKeyValueObserverRegistration, NSObjectProtocol, NSString, ns_string,
    };
    use objc2_network_extension::{
        NEFilterDataProvider, NEFilterFlow, NEFilterNewFlowVerdict, NEFilterReport,
        NEFilterReportFrequency, NEProvider, NEProviderStopReason,
    };
    use std::sync::{
        Mutex, OnceLock, Weak,
        atomic::{AtomicBool, Ordering},
    };
    #[allow(non_upper_case_globals)]
    static controller: OnceLock<macosFilterController> = OnceLock::new();
    /// One explicit policy authority per provider process. No installation, prompts, IPC or persistence.
    /// Publish only after host authentication/authorization; this handle itself grants no authority.
    pub struct macosFilterController {
        state: Mutex<providerState>,
        extensionStarted: AtomicBool,
        reports: Mutex<Weak<crate::observe::reports::macosFilterReports>>,
        managedProvider: Option<String>,
    }
    impl macosFilterController {
        /// Opt in to future flow-close reports in this provider process. One live subscription.
        /// No periodic reports, persistence, app IPC or retrospective coverage are enabled.
        pub fn openReports(
            &self,
            capacity: usize,
        ) -> io::Result<Arc<crate::observe::reports::macosFilterReports>> {
            self.openReportSubscription(capacity, None)
        }
        /// Requests periodic statistics and close reports for future verdicts. Native timing and
        /// count intervals are not guaranteed; unsupported runtimes fail before subscribing.
        pub fn openPeriodicReports(
            &self,
            capacity: usize,
            frequency: crate::observe::reports::macosReportFrequency,
        ) -> io::Result<Arc<crate::observe::reports::macosFilterReports>> {
            let probe = unsafe { NEFilterNewFlowVerdict::allowVerdict() };
            if !probe.respondsToSelector(sel!(setStatisticsReportFrequency:)) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Periodic filter reports require native statistics-report support",
                ));
            }
            self.openReportSubscription(capacity, Some(frequency))
        }
        fn openReportSubscription(
            &self,
            capacity: usize,
            frequency: Option<crate::observe::reports::macosReportFrequency>,
        ) -> io::Result<Arc<crate::observe::reports::macosFilterReports>> {
            let mut slot = self
                .reports
                .lock()
                .map_err(|_| io::Error::other("Report subscription poisoned"))?;
            if slot.upgrade().is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "Report subscription already open",
                ));
            }
            let reports = Arc::new(crate::observe::reports::macosFilterReports::new(
                capacity, frequency,
            )?);
            *slot = Arc::downgrade(&reports);
            Ok(reports)
        }
        fn reportSubscription(&self) -> Option<Arc<crate::observe::reports::macosFilterReports>> {
            self.reports.lock().ok()?.upgrade()
        }

        /// Strict revision ordering is retained across stop/restart within this process only.
        pub fn publish(&self, policy: flowPolicy) -> io::Result<()> {
            self.requireDirectAuthority()?;
            self.state
                .lock()
                .map_err(|_| io::Error::other("Filter state poisoned"))?
                .policy
                .publish(policy)
        }
        /// Revocation makes subsequent callbacks drop. Already allowed flows are unaffected.
        pub fn revoke(&self, revision: u64) -> io::Result<()> {
            self.requireDirectAuthority()?;
            self.state
                .lock()
                .map_err(|_| io::Error::other("Filter state poisoned"))?
                .policy
                .revoke(revision)
        }
        fn requireDirectAuthority(&self) -> io::Result<()> {
            if self.managedProvider.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Managed policy must arrive through native filter preferences",
                ));
            }
            Ok(())
        }
        /// Lifecycle readiness only; a running provider can still drop all flows after revocation.
        pub fn isRunning(&self) -> io::Result<bool> {
            Ok(self
                .state
                .lock()
                .map_err(|_| io::Error::other("Filter state poisoned"))?
                .ready)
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
    struct providerInstance {
        owner: Arc<()>,
        observing: Mutex<bool>,
    }
    #[allow(non_upper_case_globals)]
    static policyContext: AtomicBool = AtomicBool::new(false);
    fn context() -> *mut std::ffi::c_void {
        (&policyContext as *const AtomicBool).cast_mut().cast()
    }
    define_class!(
        #[unsafe(super = NEFilterDataProvider)]
        #[name = "unifinetSocketFilterProvider"]
        #[ivars = providerInstance]
        struct socketFilterProvider;
        unsafe impl NSObjectProtocol for socketFilterProvider {}
        impl socketFilterProvider {
            #[unsafe(method_id(init))]
            fn init(this: Allocated<Self>) -> Retained<Self> {
                let this = this.set_ivars(providerInstance { owner: Arc::new(()), observing: Mutex::new(false) });
                unsafe { msg_send![super(this), init] }
            }
            #[unsafe(method(startFilterWithCompletionHandler:))]
            fn start(&self, completion: &DynBlock<dyn Fn(*mut NSError)>) {
                let claimed = std::cell::Cell::new(false);
                let ready = boundary(false, || self.beginNative(&claimed));
                if !ready && claimed.get() { boundary((), || self.stopNative()); }
                if ready { completion.call((std::ptr::null_mut(),)); }
                else {
                    let error = unsafe { NSError::errorWithDomain_code_userInfo(ns_string!("org.unifinet.filter"), 1, None) };
                    completion.call((Retained::as_ptr(&error).cast_mut(),));
                }
            }
            #[unsafe(method(stopFilterWithReason:completionHandler:))]
            fn stop(&self, reason: NEProviderStopReason, completion: &DynBlock<dyn Fn()>) {
                let _ = reason;
                boundary((), || self.stopNative());
                completion.call(());
            }
            #[unsafe(method(observeValueForKeyPath:ofObject:change:context:))]
            fn configurationChanged(&self, keyPath: Option<&NSString>, object: Option<&AnyObject>, change: Option<&NSDictionary<NSKeyValueChangeKey, AnyObject>>, nativeContext: *mut std::ffi::c_void) {
                let ours: &AnyObject = self;
                if nativeContext == context() && object.is_some_and(|value| std::ptr::eq(value, ours)) && keyPath.is_some_and(|key| key.isEqualToString(ns_string!("filterConfiguration"))) {
                    if !boundary(false, || { self.refreshManaged(); true }) {
                        if let Some(value) = controller.get() { if let Ok(mut state) = value.state.lock() { state.invalidate(&self.ivars().owner); } }
                    }
                } else {
                    unsafe { let _: () = msg_send![super(self), observeValueForKeyPath: keyPath, ofObject: object, change: change, context: nativeContext]; }
                }
            }
            #[unsafe(method_id(handleNewFlow:))]
            fn newFlow(&self, flow: &NEFilterFlow) -> Retained<NEFilterNewFlowVerdict> {
                let action = boundary(macosFilterAction::drop, || {
                    let Some(value) = controller.get() else { return macosFilterAction::drop; };
                    let Ok(state) = value.state.try_lock() else { return macosFilterAction::drop; };
                    state.decide(&self.ivars().owner, |policy| super::super::filter::evaluate(policy, flow).decision)
                });
                let verdict = match action {
                    macosFilterAction::allow => unsafe { NEFilterNewFlowVerdict::allowVerdict() },
                    macosFilterAction::drop => unsafe { NEFilterNewFlowVerdict::dropVerdict() },
                };
                boundary((), || {
                    if let Some(reports) = controller.get().and_then(|value| value.reportSubscription()) {
                        unsafe {
                            verdict.setShouldReport(true);
                            if let Some(frequency) = reports.frequency() {
                                verdict.setStatisticsReportFrequency(NEFilterReportFrequency(frequency.nativeValue()));
                            }
                        }
                    }
                });
                verdict
            }
            #[unsafe(method(handleReport:))]
            fn report(&self, report: &NEFilterReport) {
                boundary((), || {
                    let Some(value) = controller.get() else { return; };
                    let Some(reports) = value.reportSubscription() else { return; };
                    let owned = value.state.try_lock().ok().is_some_and(|state| state.owns(&self.ivars().owner));
                    if !owned { reports.noteDrop(); return; }
                    if !boundary(false, || { match super::super::reports::decode(report, reports.capturesProcesses()) { Ok(record) => { reports.push(record); true }, Err(_) => false } }) { reports.noteDrop(); }
                });
            }
        }
    );
    impl socketFilterProvider {
        fn refreshManaged(&self) {
            let Some(value) = controller.get() else {
                return;
            };
            let Some(expected) = &value.managedProvider else {
                return;
            };
            let configuration = unsafe { self.filterConfiguration() };
            let update = super::super::policy::read(&configuration, expected);
            if let Ok(mut state) = value.state.lock() {
                let _ = state.receive(&self.ivars().owner, update);
            }
        }
        fn beginNative(&self, claimed: &std::cell::Cell<bool>) -> bool {
            let Some(value) = controller.get() else {
                return false;
            };
            let Ok(mut observing) = self.ivars().observing.lock() else {
                return false;
            };
            if value.managedProvider.is_none() {
                let ready = value
                    .state
                    .try_lock()
                    .ok()
                    .is_some_and(|mut state| state.start(&self.ivars().owner).is_ok());
                claimed.set(ready);
                return ready;
            }
            if !value
                .state
                .lock()
                .ok()
                .is_some_and(|mut state| state.begin(&self.ivars().owner).is_ok())
            {
                return false;
            }
            claimed.set(true);
            // Subscribe before the initial read so configuration changes cannot fall in a setup gap.
            unsafe {
                self.addObserver_forKeyPath_options_context(
                    self,
                    ns_string!("filterConfiguration"),
                    NSKeyValueObservingOptions::New,
                    context(),
                );
            }
            *observing = true;
            self.refreshManaged();
            value
                .state
                .lock()
                .ok()
                .is_some_and(|mut state| state.finishStart(&self.ivars().owner))
        }
        fn stopNative(&self) {
            let mut observing = self
                .ivars()
                .observing
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if let Some(value) = controller.get() {
                if let Ok(mut state) = value.state.lock() {
                    state.stop(&self.ivars().owner);
                }
            }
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
        }
    }
    impl Drop for socketFilterProvider {
        fn drop(&mut self) {
            boundary((), || self.stopNative());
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
        fn periodicSubscriptionHonorsRuntimeAndSingleOwner() {
            use crate::observe::reports::macosReportFrequency;
            let value = macosFilterController {
                state: Mutex::new(providerState::managed(0)),
                extensionStarted: AtomicBool::new(false),
                reports: Mutex::new(Weak::new()),
                managedProvider: None,
            };
            let probe = unsafe { NEFilterNewFlowVerdict::allowVerdict() };
            let supports = probe.respondsToSelector(sel!(setStatisticsReportFrequency:));
            let result = value.openPeriodicReports(2, macosReportFrequency::medium);
            if supports {
                let reports = result.unwrap();
                assert_eq!(reports.frequency(), Some(macosReportFrequency::medium));
                assert!(
                    matches!(value.openReports(1), Err(error) if error.kind() == io::ErrorKind::AlreadyExists)
                );
                drop(reports);
            } else {
                assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::Unsupported));
            }
            assert!(value.reportSubscription().is_none());
            assert_eq!(value.openReports(1).unwrap().frequency(), None);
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
        register(providerState::new(policy, fallback), None)
    }
    /// Register a real signed provider bundle for bounded native preference policy delivery.
    /// revisionFloor is a trusted restart watermark; zero permits any nonzero initial revision.
    /// Empty/malformed/stale configuration fails closed. Native preferences are not encrypted.
    pub fn registerMacosManagedFilterProvider(
        expectedProvider: &str,
        revisionFloor: u64,
    ) -> io::Result<&'static macosFilterController> {
        crate::control::filter::validateBundleIdentifier(expectedProvider)?;
        MainThreadMarker::new().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Register filter on the main thread",
            )
        })?;
        let bundle = NSBundle::mainBundle().bundleIdentifier().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Managed filter requires an identified provider bundle",
            )
        })?;
        if bundle.length() > 255 || bundle.to_string() != expectedProvider {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Provider bundle identifier mismatch",
            ));
        }
        register(
            providerState::managed(revisionFloor),
            Some(expectedProvider.into()),
        )
    }
    fn register(
        state: providerState,
        managedProvider: Option<String>,
    ) -> io::Result<&'static macosFilterController> {
        MainThreadMarker::new().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Register filter on the main thread",
            )
        })?;
        super::super::claimSocketProviderMode()?;
        controller
            .set(macosFilterController {
                state: Mutex::new(state),
                extensionStarted: AtomicBool::new(false),
                reports: Mutex::new(Weak::new()),
                managedProvider,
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
    #[cfg(feature = "trafficObserve")]
    pub(crate) fn openReports(
        capacity: usize,
        frequency: Option<crate::observe::reports::macosReportFrequency>,
    ) -> io::Result<Arc<crate::observe::reports::macosFilterReports>> {
        let value = controller.get().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "Register this process's filter provider first",
            )
        })?;
        match frequency {
            None => value.openReports(capacity),
            Some(frequency) => value.openPeriodicReports(capacity, frequency),
        }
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
#[cfg(all(target_os = "macos", feature = "trafficObserve"))]
pub(crate) use native::openReports;
#[cfg(target_os = "macos")]
pub use native::{
    macosFilterController, registerMacosFilterProvider, registerMacosManagedFilterProvider,
    startMacosFilterExtension,
};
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
    fn record(revision: u64) -> io::Result<(Vec<u8>, macosFilterPolicyUpdate)> {
        let update = macosFilterPolicyUpdate::publish {
            policy: flowPolicy::new(revision, &[]).unwrap(),
            fallback: macosFilterFallback {
                insufficientEvidence: macosFilterAction::drop,
                outOfScope: macosFilterAction::allow,
            },
        };
        Ok((update.encode().unwrap(), update))
    }
    #[test]
    fn managedRecordsAreIdempotentButCannotReplayAfterRevocation() {
        let mut state = providerState::managed(4);
        let owner = Arc::new(());
        state.begin(&owner).unwrap();
        assert!(!state.finishStart(&owner));
        state.receive(&owner, record(5)).unwrap();
        assert!(state.finishStart(&owner));
        state.receive(&owner, record(5)).unwrap();
        assert_eq!(state.policy.revision(), 5);
        assert_eq!(
            state.decide(&owner, |_| flowDecision::allow),
            macosFilterAction::allow
        );
        assert!(state.receive(&owner, record(4)).is_err());
        assert_eq!(
            state.decide(&owner, |_| panic!("stale policy evaluated")),
            macosFilterAction::drop
        );
        assert!(state.receive(&owner, record(5)).is_err());
        state.receive(&owner, record(6)).unwrap();
        let revoke = macosFilterPolicyUpdate::revoke { revision: 6 };
        state
            .receive(&owner, Ok((revoke.encode().unwrap(), revoke)))
            .unwrap();
        assert!(state.receive(&owner, record(6)).is_err());
        state.receive(&owner, record(7)).unwrap();
        state.stop(&owner);
        let fresh = Arc::new(());
        state.begin(&fresh).unwrap();
        assert!(state.receive(&fresh, record(7)).is_err());
        state.receive(&fresh, record(8)).unwrap();
        assert!(state.finishStart(&fresh));
        assert!(
            state
                .receive(&owner, Err(io::Error::other("old callback")))
                .is_err()
        );
        assert_eq!(state.policy.revision(), 8);
        assert_eq!(
            state.decide(&fresh, |_| flowDecision::allow),
            macosFilterAction::allow
        );
        assert!(
            state
                .receive(&fresh, Err(io::Error::other("malformed native record")))
                .is_err()
        );
        assert!(state.policy.snapshot().is_none());
        assert_eq!(state.policy.revision(), 8);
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
