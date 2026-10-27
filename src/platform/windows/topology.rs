//! Windows IP Helper invalidations; bounded callback queue, not exact object history.
#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
use crate::system::topology::{topologyBatch, topologyChange, topologyChangeKind, topologyDomain};
use std::{
    collections::VecDeque,
    fmt, io,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

/// Callback events coalesced before the caller drains them. The public read limit
/// is also bounded by 256, so callback memory stays fixed after open.
const queueCapacity: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum notificationKind {
    add,
    delete,
    parameter,
    initial,
    unknown,
}

/// Add/parameter are invalidations, delete is a removal hint. Initial and unknown
/// native notifications cannot be represented exactly, so they request a resync.
fn classified(domain: topologyDomain, kind: notificationKind) -> Option<topologyChange> {
    Some(match kind {
        notificationKind::add | notificationKind::parameter => topologyChange {
            domain,
            kind: topologyChangeKind::changed,
        },
        notificationKind::delete => topologyChange {
            domain,
            kind: topologyChangeKind::removed,
        },
        notificationKind::initial | notificationKind::unknown => return None,
    })
}

struct changes {
    entries: VecDeque<topologyChange>,
    overflow: bool,
}

impl changes {
    fn new() -> Self {
        Self {
            entries: VecDeque::with_capacity(queueCapacity),
            overflow: false,
        }
    }
    fn push(&mut self, domain: topologyDomain, kind: notificationKind) {
        let Some(change) = classified(domain, kind) else {
            self.overflow = true;
            return;
        };
        if self.entries.len() == queueCapacity {
            self.overflow = true;
        } else {
            self.entries.push_back(change);
        }
    }
}

struct context {
    changes: Mutex<changes>,
    failed: AtomicBool,
    #[cfg(windows)]
    ready: std::os::windows::io::OwnedHandle,
    #[cfg(windows)]
    eventError: std::sync::atomic::AtomicI32,
}

impl context {
    fn new() -> io::Result<Self> {
        #[cfg(windows)]
        let ready = {
            use std::os::windows::io::FromRawHandle;
            let raw = unsafe {
                windows_sys::Win32::System::Threading::CreateEventW(
                    std::ptr::null(),
                    1,
                    1,
                    std::ptr::null(),
                )
            };
            if raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(raw) }
        };
        Ok(Self {
            changes: Mutex::new(changes::new()),
            failed: AtomicBool::new(false),
            #[cfg(windows)]
            ready,
            #[cfg(windows)]
            eventError: std::sync::atomic::AtomicI32::new(0),
        })
    }
    fn signal(&self) {
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            if unsafe {
                windows_sys::Win32::System::Threading::SetEvent(self.ready.as_raw_handle())
            } == 0
            {
                self.eventError.store(
                    io::Error::last_os_error().raw_os_error().unwrap_or(0),
                    Ordering::Release,
                );
                self.failed.store(true, Ordering::Release);
            }
        }
    }
    fn fail(&self) {
        self.failed.store(true, Ordering::Release);
        self.signal();
    }
    fn failure(&self) -> io::Error {
        #[cfg(windows)]
        {
            let code = self.eventError.load(Ordering::Acquire);
            if code != 0 {
                return io::Error::from_raw_os_error(code);
            }
        }
        callbackFailure()
    }
    /// Called only from native notification callbacks. A poisoned or failed state
    /// is terminal and must not be converted into an empty successful read.
    fn push(&self, domain: topologyDomain, kind: notificationKind) {
        let Ok(mut changes) = self.changes.lock() else {
            self.fail();
            return;
        };
        if self.failed.load(Ordering::Acquire) {
            return;
        }
        changes.push(domain, kind);
        self.signal();
    }
}

fn callbackFailure() -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "Windows topology callback state failed; discard cached topology",
    )
}

/// Drains one caller batch. Overflow is reported once; queued invalidations stay
/// available for later reads even when the output limit was smaller than the queue.
fn drain(context: &context, initial: bool, limit: usize) -> io::Result<topologyBatch> {
    if context.failed.load(Ordering::Acquire) {
        return Err(context.failure());
    }
    let mut changes = context.changes.lock().map_err(|_| context.failure())?;
    if context.failed.load(Ordering::Acquire) {
        return Err(context.failure());
    }
    let mut batch = topologyBatch {
        changes: Vec::new(),
        resyncRequired: initial || changes.overflow,
        budgetExhausted: false,
    };
    changes.overflow = false;
    while batch.changes.len() < limit {
        let Some(change) = changes.entries.pop_front() else {
            break;
        };
        batch.changes.push(change);
    }
    batch.budgetExhausted = !changes.entries.is_empty();
    #[cfg(windows)]
    if !batch.budgetExhausted {
        use std::os::windows::io::AsRawHandle;
        // Reset under the producer lock so a new callback cannot lose its wakeup.
        if unsafe {
            windows_sys::Win32::System::Threading::ResetEvent(context.ready.as_raw_handle())
        } == 0
        {
            context.eventError.store(
                io::Error::last_os_error().raw_os_error().unwrap_or(0),
                Ordering::Release,
            );
            context.fail();
            return Err(context.failure());
        }
    }
    Ok(batch)
}

/// Registration or cancellation outcome. Cleanup failures mean the native
/// callback context may still be reachable and must not be freed.
#[derive(Debug)]
pub struct windowsTopologyError {
    pub operation: &'static str,
    pub nativeOsError: Option<i32>,
    pub cleanupFailures: Vec<(&'static str, i32)>,
    pub untrackedRegistration: bool,
}

impl windowsTopologyError {
    pub fn contextRetained(&self) -> bool {
        self.untrackedRegistration || !self.cleanupFailures.is_empty()
    }
}

impl fmt::Display for windowsTopologyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Windows topology {} failed (native code {:?})",
            self.operation, self.nativeOsError
        )?;
        for (operation, code) in &self.cleanupFailures {
            write!(
                formatter,
                "; cleanup for {operation} failed (native code {code})"
            )?;
        }
        if self.untrackedRegistration {
            write!(
                formatter,
                "; native registration may be active without a cancellation handle"
            )?;
        }
        Ok(())
    }
}

impl std::error::Error for windowsTopologyError {}

#[cfg(windows)]
use std::{ffi::c_void, panic::AssertUnwindSafe};
#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::HANDLE,
    NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
        MIB_UNICASTIPADDRESS_ROW, MibAddInstance, MibDeleteInstance, MibInitialNotification,
        MibParameterNotification, NotifyIpInterfaceChange, NotifyRouteChange2,
        NotifyUnicastIpAddressChange,
    },
    Networking::WinSock::AF_UNSPEC,
};

#[cfg(windows)]
impl notificationKind {
    fn fromNative(value: MIB_NOTIFICATION_TYPE) -> Self {
        match value {
            MibAddInstance => Self::add,
            MibDeleteInstance => Self::delete,
            MibParameterNotification => Self::parameter,
            MibInitialNotification => Self::initial,
            _ => Self::unknown,
        }
    }
}

/// The OS may invoke these callbacks on arbitrary threads. No Rust unwind is
/// allowed to cross that boundary.
#[cfg(windows)]
fn deliver(
    callerContext: *const c_void,
    domain: topologyDomain,
    notificationType: MIB_NOTIFICATION_TYPE,
) {
    if callerContext.is_null() {
        return;
    }
    let context = unsafe { &*callerContext.cast::<context>() };
    let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| {
        context.push(domain, notificationKind::fromNative(notificationType));
    }));
    if let Err(payload) = outcome {
        // A custom panic payload destructor could itself unwind across the FFI boundary.
        std::mem::forget(payload);
        context.fail();
    }
}

#[cfg(windows)]
unsafe extern "system" fn interfaceCallback(
    callerContext: *const c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    notificationType: MIB_NOTIFICATION_TYPE,
) {
    deliver(callerContext, topologyDomain::link, notificationType);
}

#[cfg(windows)]
unsafe extern "system" fn routeCallback(
    callerContext: *const c_void,
    _row: *const MIB_IPFORWARD_ROW2,
    notificationType: MIB_NOTIFICATION_TYPE,
) {
    deliver(callerContext, topologyDomain::route, notificationType);
}

#[cfg(windows)]
unsafe extern "system" fn addressCallback(
    callerContext: *const c_void,
    _row: *const MIB_UNICASTIPADDRESS_ROW,
    notificationType: MIB_NOTIFICATION_TYPE,
) {
    deliver(callerContext, topologyDomain::address, notificationType);
}

#[cfg(windows)]
struct registration {
    operation: &'static str,
    handle: HANDLE,
}

/// Retains the native registrations and callback context until cancellation is
/// acknowledged. No worker thread is created; callbacks run on OS-provided threads.
#[cfg(windows)]
pub(crate) struct nativeWatcher {
    initial: bool,
    registrations: Vec<registration>,
    context: Option<Box<context>>,
    untrackedRegistration: bool,
}

#[cfg(windows)]
impl nativeWatcher {
    pub(crate) fn open() -> io::Result<Self> {
        let context = Box::new(context::new()?);
        let callerContext = (&*context as *const context).cast::<c_void>();
        let mut watcher = Self {
            initial: true,
            registrations: Vec::with_capacity(3),
            context: Some(context),
            untrackedRegistration: false,
        };
        if let Err(error) = watcher.registerAll(callerContext) {
            return Err(watcher.failOpen(error));
        }
        Ok(watcher)
    }

    /// Nonblocking local queue drain; native callbacks may keep arriving afterwards.
    pub(crate) fn read(&mut self, limit: usize) -> io::Result<topologyBatch> {
        let initial = std::mem::replace(&mut self.initial, false);
        let context = self.context.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "Windows topology watcher is closed",
            )
        })?;
        drain(context, initial, limit)
    }

    /// Returns an error if any registration may still be active. The context is
    /// deliberately retained in that case; callers may retry, and Drop does so.
    pub(crate) fn close(&mut self) -> io::Result<()> {
        if self.context.is_none() {
            return Ok(());
        }
        let cleanupFailures = self.cancelRegistrations();
        if cleanupFailures.is_empty() && !self.untrackedRegistration {
            self.context = None;
            Ok(())
        } else {
            Err(io::Error::other(windowsTopologyError {
                operation: "close",
                nativeOsError: cleanupFailures.first().map(|(_, code)| *code),
                cleanupFailures,
                untrackedRegistration: self.untrackedRegistration,
            }))
        }
    }

    fn registerAll(&mut self, callerContext: *const c_void) -> io::Result<()> {
        self.registerOne("interface", |handle| unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(interfaceCallback),
                callerContext,
                false,
                handle,
            )
        })?;
        self.registerOne("address", |handle| unsafe {
            NotifyUnicastIpAddressChange(
                AF_UNSPEC,
                Some(addressCallback),
                callerContext,
                false,
                handle,
            )
        })?;
        self.registerOne("route", |handle| unsafe {
            NotifyRouteChange2(AF_UNSPEC, Some(routeCallback), callerContext, false, handle)
        })?;
        Ok(())
    }

    fn registerOne(
        &mut self,
        operation: &'static str,
        register: impl FnOnce(*mut HANDLE) -> u32,
    ) -> io::Result<()> {
        let mut handle: HANDLE = std::ptr::null_mut();
        let status = register(&mut handle);
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        if handle.is_null() {
            // The registration may be active, but there is no handle to cancel it.
            self.untrackedRegistration = true;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Native topology registration returned no cancellation handle",
            ));
        }
        self.registrations.push(registration { operation, handle });
        Ok(())
    }

    /// Cancels every remaining registration, keeping failures visible. Successful
    /// cancellations are removed so a retry only targets registrations still live.
    /// Call only from a non-callback thread: cancellation blocks for in-flight
    /// callbacks, and that acknowledgement is what makes freeing the context safe.
    fn cancelRegistrations(&mut self) -> Vec<(&'static str, i32)> {
        let mut failures = Vec::new();
        let mut index = 0;
        while index < self.registrations.len() {
            let registration = &self.registrations[index];
            let status = unsafe { CancelMibChangeNotify2(registration.handle) };
            if status == 0 {
                self.registrations.remove(index);
            } else {
                failures.push((registration.operation, status as i32));
                index += 1;
            }
        }
        failures
    }

    /// A failed open must not leak a context that no registration can reach.
    /// Cleanup failures are returned with their native codes; Drop then retries
    /// cancellation and leaks only if the callback context may still be live.
    fn failOpen(&mut self, error: io::Error) -> io::Error {
        let cleanupFailures = self.cancelRegistrations();
        if cleanupFailures.is_empty() && !self.untrackedRegistration {
            self.context = None;
            error
        } else {
            io::Error::other(windowsTopologyError {
                operation: "open",
                nativeOsError: error.raw_os_error(),
                cleanupFailures,
                untrackedRegistration: self.untrackedRegistration,
            })
        }
    }
}

#[cfg(windows)]
impl Drop for nativeWatcher {
    fn drop(&mut self) {
        if self.context.is_none() {
            return;
        }
        let cleanupFailures = self.cancelRegistrations();
        if cleanupFailures.is_empty() && !self.untrackedRegistration {
            self.context = None;
        } else if let Some(context) = self.context.take() {
            // Cancellation was not acknowledged: a native callback may still use this
            // memory, so freeing it would be a use-after-free. Leak it conservatively.
            std::mem::forget(context);
        }
    }
}

#[cfg(test)]
mod checks {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    #[test]
    fn notificationKindsMapToDomainInvalidations() {
        for (kind, expected) in [
            (notificationKind::add, Some(topologyChangeKind::changed)),
            (
                notificationKind::parameter,
                Some(topologyChangeKind::changed),
            ),
            (notificationKind::delete, Some(topologyChangeKind::removed)),
            (notificationKind::initial, None),
            (notificationKind::unknown, None),
        ] {
            let change = classified(topologyDomain::route, kind);
            assert_eq!(change.map(|change| change.kind), expected);
            assert_eq!(
                change.map(|change| change.domain),
                expected.map(|_| topologyDomain::route)
            );
        }
    }

    #[test]
    fn queueIsBoundedAndOverflowRequiresOneResync() {
        let context = context::new().unwrap();
        for _ in 0..queueCapacity {
            context.push(topologyDomain::link, notificationKind::add);
        }
        assert!(!context.changes.lock().unwrap().overflow);
        context.push(topologyDomain::link, notificationKind::add);
        assert!(context.changes.lock().unwrap().overflow);
        let batch = drain(&context, false, queueCapacity).unwrap();
        assert_eq!(batch.changes.len(), queueCapacity);
        assert!(batch.resyncRequired);
        assert!(!batch.budgetExhausted);
        let next = drain(&context, false, queueCapacity).unwrap();
        assert!(next.changes.is_empty());
        assert!(!next.resyncRequired);
        assert!(!next.budgetExhausted);
    }

    #[test]
    fn initialAndUnknownNotificationsOnlyRequestResync() {
        let context = context::new().unwrap();
        context.push(topologyDomain::address, notificationKind::initial);
        context.push(topologyDomain::route, notificationKind::unknown);
        let batch = drain(&context, false, 1).unwrap();
        assert!(batch.changes.is_empty());
        assert!(batch.resyncRequired);
        // The overflow marker is reported once even though nothing was enqueued.
        let next = drain(&context, false, 1).unwrap();
        assert!(!next.resyncRequired);
    }

    #[test]
    fn firstReadResyncsEvenWhenTheQueueIsEmpty() {
        let context = context::new().unwrap();
        let first = drain(&context, true, 4).unwrap();
        assert!(first.resyncRequired);
        assert!(first.changes.is_empty());
        assert!(!first.budgetExhausted);
        let second = drain(&context, false, 4).unwrap();
        assert!(!second.resyncRequired);
        assert!(second.changes.is_empty());
    }

    #[test]
    fn limitLeavesPendingQueuedChangesForTheNextRead() {
        let context = context::new().unwrap();
        context.push(topologyDomain::link, notificationKind::add);
        context.push(topologyDomain::address, notificationKind::delete);
        context.push(topologyDomain::route, notificationKind::parameter);
        let first = drain(&context, false, 2).unwrap();
        assert_eq!(
            first
                .changes
                .iter()
                .map(|change| change.domain)
                .collect::<Vec<_>>(),
            [topologyDomain::link, topologyDomain::address]
        );
        assert_eq!(first.changes[1].kind, topologyChangeKind::removed);
        assert!(first.budgetExhausted);
        let second = drain(&context, false, 2).unwrap();
        assert_eq!(second.changes.len(), 1);
        assert_eq!(second.changes[0].domain, topologyDomain::route);
        assert_eq!(second.changes[0].kind, topologyChangeKind::changed);
        assert!(!second.budgetExhausted);
    }

    #[test]
    fn failedOrPoisonedCallbackStateNeverReadsAsEmptySuccess() {
        let failed = context::new().unwrap();
        failed.failed.store(true, Ordering::Release);
        assert_eq!(
            drain(&failed, false, 1).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );

        let poisoned = context::new().unwrap();
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let _guard = poisoned.changes.lock().unwrap();
            panic!("fixture panic poisons callback queue");
        }));
        assert_eq!(
            drain(&poisoned, false, 1).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[test]
    fn cleanupErrorModelKeepsNativeVisibility() {
        let clean = windowsTopologyError {
            operation: "open",
            nativeOsError: Some(5),
            cleanupFailures: Vec::new(),
            untrackedRegistration: false,
        };
        assert!(!clean.contextRetained());
        let failed = windowsTopologyError {
            operation: "close",
            nativeOsError: Some(6),
            cleanupFailures: vec![("route", 87)],
            untrackedRegistration: false,
        };
        assert!(failed.contextRetained());
        let text = failed.to_string();
        assert!(text.contains("close"));
        assert!(text.contains("87"));
        assert!(text.contains("route"));
        let untracked = windowsTopologyError {
            operation: "open",
            nativeOsError: None,
            cleanupFailures: Vec::new(),
            untrackedRegistration: true,
        };
        assert!(untracked.contextRetained());
        let wrapped = io::Error::other(failed);
        assert_eq!(
            wrapped
                .get_ref()
                .unwrap()
                .downcast_ref::<windowsTopologyError>()
                .unwrap()
                .cleanupFailures,
            [("route", 87)]
        );
    }

    #[cfg(windows)]
    #[test]
    fn nativeNotificationTypesAreNotGuessed() {
        assert_eq!(
            notificationKind::fromNative(MibAddInstance),
            notificationKind::add
        );
        assert_eq!(
            notificationKind::fromNative(MibDeleteInstance),
            notificationKind::delete
        );
        assert_eq!(
            notificationKind::fromNative(MibParameterNotification),
            notificationKind::parameter
        );
        assert_eq!(
            notificationKind::fromNative(MibInitialNotification),
            notificationKind::initial
        );
        assert_eq!(notificationKind::fromNative(-1), notificationKind::unknown);
    }

    #[cfg(windows)]
    #[test]
    fn nullCallbackContextIsIgnoredWithoutUnwind() {
        unsafe {
            interfaceCallback(std::ptr::null(), std::ptr::null(), MibParameterNotification);
            routeCallback(std::ptr::null(), std::ptr::null(), MibParameterNotification);
            addressCallback(std::ptr::null(), std::ptr::null(), MibParameterNotification);
        }
    }
}

#[cfg(windows)]
impl std::os::windows::io::AsHandle for nativeWatcher {
    fn as_handle(&self) -> std::os::windows::io::BorrowedHandle<'_> {
        std::os::windows::io::AsHandle::as_handle(
            &self.context.as_ref().expect("live topology watcher").ready,
        )
    }
}
#[cfg(all(test, windows))]
mod readinessChecks {
    use super::*;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::{
        Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
        System::Threading::WaitForSingleObject,
    };
    #[test]
    fn manualReadinessStaysSignaledUntilQueueDrains() {
        let context = context::new().unwrap();
        let wait = || unsafe { WaitForSingleObject(context.ready.as_raw_handle(), 0) };
        assert_eq!(wait(), WAIT_OBJECT_0);
        drain(&context, true, 1).unwrap();
        assert_eq!(wait(), WAIT_TIMEOUT);
        context.push(topologyDomain::link, notificationKind::add);
        context.push(topologyDomain::route, notificationKind::delete);
        assert_eq!(wait(), WAIT_OBJECT_0);
        assert!(drain(&context, false, 1).unwrap().budgetExhausted);
        assert_eq!(wait(), WAIT_OBJECT_0);
        drain(&context, false, 1).unwrap();
        assert_eq!(wait(), WAIT_TIMEOUT);
        context.push(topologyDomain::route, notificationKind::unknown);
        assert_eq!(wait(), WAIT_OBJECT_0);
        assert!(drain(&context, false, 1).unwrap().resyncRequired);
        assert_eq!(wait(), WAIT_TIMEOUT);
        context.fail();
        assert_eq!(wait(), WAIT_OBJECT_0);
        assert!(drain(&context, false, 1).is_err());
    }
}
