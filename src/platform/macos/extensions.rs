//! Owned observation of native SystemExtensions requests; no signing or approval bypass.
#![allow(non_snake_case, non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum outcome {
    pending,
    completed,
    rebootRequired,
    failed,
    unknown(isize),
}
#[derive(Debug)]
struct progress {
    outcome: outcome,
    approvalRequired: bool,
    replacementOffered: bool,
}
impl Default for progress {
    fn default() -> Self {
        Self {
            outcome: outcome::pending,
            approvalRequired: false,
            replacementOffered: false,
        }
    }
}
impl progress {
    fn approval(&mut self) {
        if self.outcome == outcome::pending {
            self.approvalRequired = true;
        }
    }
    fn replacement(&mut self) -> bool {
        if self.outcome != outcome::pending {
            return false;
        }
        self.replacementOffered = true;
        true
    }
    fn finish(&mut self, value: isize) {
        if self.outcome == outcome::pending {
            self.outcome = match value {
                0 => outcome::completed,
                1 => outcome::rebootRequired,
                value => outcome::unknown(value),
            };
        }
    }
    fn fail(&mut self) -> bool {
        if self.outcome != outcome::pending {
            return false;
        }
        self.outcome = outcome::failed;
        true
    }
}
#[cfg(target_os = "macos")]
mod native {
    use super::*;
    use crate::control::filter::{
        macosExtensionOperation, macosExtensionReplacement, validateBundleIdentifier,
    };
    use dispatch2::DispatchQueue;
    use objc2::{
        DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, rc::Retained,
        runtime::ProtocolObject,
    };
    use objc2_foundation::{NSError, NSObject, NSObjectProtocol, NSString};
    use objc2_system_extensions::{
        OSSystemExtensionManager, OSSystemExtensionProperties, OSSystemExtensionReplacementAction,
        OSSystemExtensionRequest, OSSystemExtensionRequestDelegate, OSSystemExtensionRequestResult,
    };
    use std::{
        cell::{Cell, RefCell},
        fmt, io,
    };
    /// Latest request state, not a history or proof that a content filter is enforcing policy.
    #[derive(Clone)]
    #[non_exhaustive]
    pub enum macosExtensionStatus {
        pending {
            approvalRequired: bool,
            replacementOffered: bool,
        },
        completed,
        rebootRequired,
        failed {
            error: Retained<NSError>,
        },
        unknownResult {
            nativeResult: isize,
        },
    }
    impl fmt::Debug for macosExtensionStatus {
        fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::pending {
                    approvalRequired,
                    replacementOffered,
                } => output
                    .debug_struct("pending")
                    .field("approvalRequired", approvalRequired)
                    .field("replacementOffered", replacementOffered)
                    .finish(),
                Self::completed => output.write_str("completed"),
                Self::rebootRequired => output.write_str("rebootRequired"),
                Self::failed { .. } => output.write_str("failed { .. }"),
                Self::unknownResult { nativeResult } => output
                    .debug_struct("unknownResult")
                    .field("nativeResult", nativeResult)
                    .finish(),
            }
        }
    }
    struct nativeProgress {
        progress: progress,
        error: Option<Retained<NSError>>,
    }
    struct delegateState {
        request: Retained<OSSystemExtensionRequest>,
        operation: macosExtensionOperation,
        replacement: macosExtensionReplacement,
        progress: RefCell<nativeProgress>,
        lost: Cell<bool>,
    }
    define_class!(
        #[unsafe(super = NSObject)]
        #[thread_kind = MainThreadOnly]
        #[name = "unifinetExtensionRequestDelegate"]
        #[ivars = delegateState]
        struct extensionDelegate;
        unsafe impl NSObjectProtocol for extensionDelegate {}
        unsafe impl OSSystemExtensionRequestDelegate for extensionDelegate {
            #[unsafe(method(requestNeedsUserApproval:))]
            fn approval(&self, request: &OSSystemExtensionRequest) {
                self.record(request, |state| state.progress.approval());
            }
            #[unsafe(method(request:didFinishWithResult:))]
            fn finished(
                &self,
                request: &OSSystemExtensionRequest,
                result: OSSystemExtensionRequestResult,
            ) {
                self.record(request, |state| state.progress.finish(result.0));
            }
            #[unsafe(method(request:didFailWithError:))]
            fn failed(&self, request: &OSSystemExtensionRequest, error: &NSError) {
                self.record(request, |state| {
                    if state.progress.fail() {
                        state.error = Some(Retained::from(error));
                    }
                });
            }
            #[unsafe(method(request:actionForReplacingExtension:withExtension:))]
            fn replacing(
                &self,
                request: &OSSystemExtensionRequest,
                existing: &OSSystemExtensionProperties,
                replacement: &OSSystemExtensionProperties,
            ) -> OSSystemExtensionReplacementAction {
                let _ = (existing, replacement);
                let mut offered = false;
                self.record(request, |state| offered = state.progress.replacement());
                if offered
                    && !self.ivars().lost.get()
                    && self.ivars().operation == macosExtensionOperation::activate
                    && self.ivars().replacement == macosExtensionReplacement::allow
                {
                    OSSystemExtensionReplacementAction::Replace
                } else {
                    OSSystemExtensionReplacementAction::Cancel
                }
            }
        }
    );
    impl extensionDelegate {
        fn record(
            &self,
            request: &OSSystemExtensionRequest,
            action: impl FnOnce(&mut nativeProgress),
        ) {
            let state = self.ivars();
            if !std::ptr::eq(request, &*state.request) {
                state.lost.set(true);
                return;
            }
            match state.progress.try_borrow_mut() {
                Ok(mut progress) => action(&mut progress),
                Err(_) => state.lost.set(true),
            }
        }
    }
    /// Main-thread-owned handle retaining the delegate and exact native request. Drop detaches
    /// observation only: native submission is not cancelled, rolled back or deactivated.
    pub struct macosExtensionRequest {
        delegate: Retained<extensionDelegate>,
    }
    impl macosExtensionRequest {
        /// Nonblocking latest-state query. RebootRequired is not active/inactive completion;
        /// foreign/reentrant callback loss remains an error rather than a guessed success.
        pub fn status(&self) -> io::Result<macosExtensionStatus> {
            let state = self.delegate.ivars();
            if state.lost.get() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Extension request callback evidence lost",
                ));
            }
            let progress = state.progress.try_borrow().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "Extension request callback is updating",
                )
            })?;
            let value = match progress.progress.outcome {
                outcome::pending => macosExtensionStatus::pending {
                    approvalRequired: progress.progress.approvalRequired,
                    replacementOffered: progress.progress.replacementOffered,
                },
                outcome::completed => macosExtensionStatus::completed,
                outcome::rebootRequired => macosExtensionStatus::rebootRequired,
                outcome::unknown(nativeResult) => {
                    macosExtensionStatus::unknownResult { nativeResult }
                }
                outcome::failed => macosExtensionStatus::failed {
                    error: progress
                        .error
                        .as_ref()
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "Extension failure lacks native error",
                            )
                        })?
                        .clone(),
                },
            };
            if state.lost.get() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Extension request callback evidence lost",
                ));
            }
            Ok(value)
        }
    }
    impl Drop for macosExtensionRequest {
        fn drop(&mut self) {
            unsafe {
                self.delegate.ivars().request.setDelegate(None);
            }
        }
    }
    /// Submit explicit activation/deactivation from the signed containing app's main thread.
    /// macOS10.15+; requires real app/extension bundles, entitlements, signing and native approval.
    /// Keep this handle and the host's main run loop alive to observe completion. No worker,
    /// polling loop, timeout, cancellation, service installation or automatic retry is added.
    /// Replacement is an explicit trusted-host choice; Allow permits any offered version,
    /// including downgrades. Deactivation requires Deny. Native failures remain retained NSError.
    /// Multiple requests can supersede each other: the host owns ordering and reconciliation.
    pub fn requestMacosExtension(
        identifier: &str,
        operation: macosExtensionOperation,
        replacement: macosExtensionReplacement,
    ) -> io::Result<macosExtensionRequest> {
        validateBundleIdentifier(identifier)?;
        if operation == macosExtensionOperation::deactivate
            && replacement != macosExtensionReplacement::deny
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Deactivation has no replacement approval",
            ));
        }
        let main = MainThreadMarker::new().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Submit extension requests on the main thread",
            )
        })?;
        let identifier = NSString::from_str(identifier);
        let request = unsafe {
            match operation {
                macosExtensionOperation::activate => {
                    OSSystemExtensionRequest::activationRequestForExtension_queue(
                        &identifier,
                        DispatchQueue::main(),
                    )
                }
                macosExtensionOperation::deactivate => {
                    OSSystemExtensionRequest::deactivationRequestForExtension_queue(
                        &identifier,
                        DispatchQueue::main(),
                    )
                }
            }
        };
        let this = extensionDelegate::alloc(main).set_ivars(delegateState {
            request,
            operation,
            replacement,
            progress: RefCell::new(nativeProgress {
                progress: progress::default(),
                error: None,
            }),
            lost: Cell::new(false),
        });
        let delegate: Retained<extensionDelegate> = unsafe { msg_send![super(this), init] };
        let handle = macosExtensionRequest { delegate };
        unsafe {
            handle
                .delegate
                .ivars()
                .request
                .setDelegate(Some(ProtocolObject::from_ref(&*handle.delegate)));
            OSSystemExtensionManager::sharedManager()
                .submitRequest(&handle.delegate.ivars().request);
        }
        Ok(handle)
    }
}
#[cfg(target_os = "macos")]
pub use native::{macosExtensionRequest, macosExtensionStatus, requestMacosExtension};
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn approvalIsPendingAndOnlyTheFirstTerminalOutcomeWins() {
        let mut state = progress::default();
        state.approval();
        assert!(state.replacement());
        assert_eq!(state.outcome, outcome::pending);
        assert!(state.approvalRequired && state.replacementOffered);
        state.finish(1);
        assert_eq!(state.outcome, outcome::rebootRequired);
        state.finish(0);
        assert!(!state.fail());
        assert!(!state.replacement());
        assert_eq!(state.outcome, outcome::rebootRequired);
    }
    #[test]
    fn nativeResultsAndFailureRemainDistinct() {
        for (value, expected) in [
            (0, outcome::completed),
            (1, outcome::rebootRequired),
            (-1, outcome::unknown(-1)),
            (2, outcome::unknown(2)),
        ] {
            let mut state = progress::default();
            state.finish(value);
            assert_eq!(state.outcome, expected);
        }
        let mut state = progress::default();
        assert!(state.fail());
        state.finish(0);
        state.approval();
        assert_eq!(state.outcome, outcome::failed);
        assert!(!state.approvalRequired);
    }
}
