//! Owned signed-connection client; callback state contains no native objects.
#![allow(non_snake_case, non_camel_case_types)]
use super::ownership::retainedConnection;
use super::{macosReportResponses, newMacosReportInterfaces, newMacosXpcConnection};
use crate::protocols::xpc::{
    macosReportResponse, macosXpcError, macosXpcIdentity, macosXpcScope, reportInbox,
};
use block2::RcBlock;
use objc2::{AnyThread, DefinedClass, define_class, msg_send, rc::Retained};
use objc2_foundation::{NSData, NSError, NSObject, NSObjectProtocol, NSXPCConnection};
use std::{
    io,
    ptr::NonNull,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
struct clientState {
    // Identity comparison only; the owning handle pins the native connection until close.
    connection: usize,
    disposed: AtomicBool,
    inbox: Mutex<reportInbox>,
}
fn callback(weak: &Weak<clientState>, action: impl FnOnce(&clientState, &mut reportInbox)) {
    let Some(state) = weak.upgrade() else {
        return;
    };
    if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Ok(mut inbox) = state.inbox.lock() else {
            return;
        };
        if !state.disposed.load(Ordering::Acquire) {
            action(&state, &mut inbox);
        }
    })) {
        // A panic payload may panic again on destruction across the Objective-C boundary.
        std::mem::forget(payload);
        state
            .inbox
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .close();
    }
}
fn nativeError(error: &NSError) -> io::Error {
    let domain = error.domain();
    let domain = if domain.length() <= 256 {
        let text = domain.to_string();
        (text.len() <= 256).then_some(text)
    } else {
        None
    };
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        macosXpcError {
            domain,
            code: error.code(),
        },
    )
}
fn copyData(status: u32, data: Option<&NSData>) -> io::Result<Option<Vec<u8>>> {
    let Some(data) = data else {
        return Ok(None);
    };
    let length = data.length();
    if status != 0 || !(32..=crate::observe::reports::maxMacosReportBytes).contains(&length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid report response body",
        ));
    }
    let mut bytes = vec![0u8; length];
    let pointer = NonNull::new(bytes.as_mut_ptr().cast()).expect("nonempty bounded report buffer");
    // Copy exactly the checked length; never borrow native mutable storage across decoding.
    unsafe {
        data.getBytes_length(pointer, length);
    }
    Ok(Some(bytes))
}
define_class!(
    #[unsafe(super = NSObject)]
    #[name = "unifinetReportReceiver1"]
    #[ivars = Weak<clientState>]
    struct reportReceiver;
    unsafe impl NSObjectProtocol for reportReceiver {}
    unsafe impl macosReportResponses for reportReceiver {
        #[unsafe(method(deliverReports:status:data:))]
        fn deliverReports(&self, requestId: u64, status: u32, data: Option<&NSData>) {
            callback(self.ivars(), |state, inbox| {
                let current = NSXPCConnection::currentConnection();
                let owned = current.as_ref().is_some_and(|value| Retained::as_ptr(value) as usize == state.connection);
                if !owned { inbox.fail(io::ErrorKind::PermissionDenied); return; }
                if !inbox.expects(requestId) { return; }
                match copyData(status, data) {
                    Ok(bytes) => inbox.receive(requestId, status, bytes.as_deref()),
                    Err(error) => inbox.failRequest(requestId, error),
                }
            });
        }
    }
);
/// One owned native connection, one pending request and one unread result. No native handles
/// are exposed, automatic reconnect or background timer is installed, or admin authority granted.
/// Ownership can transfer under the documented native connection Sendable contract. Mutable
/// client access must be serialized; no blanket Sync implementation is provided.
pub struct macosReportClient {
    connection: retainedConnection,
    receiver: Option<Retained<reportReceiver>>,
    state: Arc<clientState>,
}
/// Binds interfaces/exported receiver and native failure handlers before activation.
/// Native signing enforcement is installed by newMacosXpcConnection. Returning succeeds before
/// any handshake or remote authorization: request/takeResponse report later failures. The signed
/// host supplies launchd registration/entitlements and the corresponding provider request object.
pub fn newMacosReportClient(
    service: &str,
    scope: macosXpcScope,
    peer: &macosXpcIdentity,
) -> io::Result<macosReportClient> {
    let interfaces = newMacosReportInterfaces()?;
    let connection = newMacosXpcConnection(service, scope, peer)?;
    let state = Arc::new(clientState {
        connection: Retained::as_ptr(&connection) as usize,
        disposed: AtomicBool::new(false),
        inbox: Mutex::new(reportInbox::new()),
    });
    let receiver = reportReceiver::alloc().set_ivars(Arc::downgrade(&state));
    let receiver: Retained<reportReceiver> = unsafe { msg_send![super(receiver), init] };
    connection.setExportedInterface(Some(&interfaces.responses));
    connection.setRemoteObjectInterface(Some(&interfaces.requests));
    // The concrete exported object implements the configured protocol and is pinned by the handle.
    unsafe {
        connection.setExportedObject(Some(&receiver));
    }
    let weak = Arc::downgrade(&state);
    let disconnected = RcBlock::new(move || {
        callback(&weak, |_, inbox| {
            inbox.fail(io::ErrorKind::ConnectionAborted)
        })
    });
    connection.setInterruptionHandler(Some(&disconnected));
    connection.setInvalidationHandler(Some(&disconnected));
    let client = macosReportClient {
        connection: retainedConnection(connection),
        receiver: Some(receiver),
        state,
    };
    client.connection.activate();
    Ok(client)
}
impl macosReportClient {
    /// Reserves before sending asynchronously. A pending request or unread result returns WouldBlock.
    /// The returned ID acknowledges local submission only. No native I/O is performed under the lock.
    pub fn request(&mut self, limit: usize, timeout: Duration) -> io::Result<u64> {
        let requestId = self
            .state
            .inbox
            .lock()
            .map_err(|_| io::Error::other("Report client poisoned"))?
            .begin(limit, timeout)?;
        let weak = Arc::downgrade(&self.state);
        let failed = RcBlock::new(move |error: NonNull<NSError>| {
            callback(&weak, |_, inbox| {
                if inbox.expects(requestId) {
                    // Foundation lends a valid nonnull NSError for the error handler invocation.
                    inbox.failRequest(requestId, nativeError(unsafe { error.as_ref() }));
                }
            })
        });
        let proxy = self.connection.remoteObjectProxyWithErrorHandler(&failed);
        // Remote interface is fixed to the owned request protocol before activation.
        unsafe {
            let _: () = msg_send![&*proxy, requestReports: requestId, limit: limit as u32];
        }
        Ok(requestId)
    }
    /// Poll from the host's bounded event/timer loop. Returns each page/rejection/error once.
    /// A timeout is cooperative: this call or response receipt observes expiry; no timer is spawned.
    /// Unknown/obsolete IDs are ignored before copying. One unread result blocks another request.
    pub fn takeResponse(&mut self) -> io::Result<Option<macosReportResponse>> {
        self.state
            .inbox
            .lock()
            .map_err(|_| io::Error::other("Report client poisoned"))?
            .take()
    }
    /// Permanently closes the local exchange, discards unread data and invalidates the connection.
    /// Does not stop the remote filter, undo its source drain, or revoke server-side reader grants.
    pub fn close(&mut self) {
        if self.state.disposed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.state
            .inbox
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .close();
        self.connection.invalidate();
        self.receiver = None;
    }
}
impl Drop for macosReportClient {
    fn drop(&mut self) {
        self.close();
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn directCallbackWithoutNativeConnectionContextCannotDeliver() {
        newMacosReportInterfaces().unwrap();
        let state = Arc::new(clientState {
            connection: 0,
            disposed: AtomicBool::new(false),
            inbox: Mutex::new(reportInbox::new()),
        });
        let id = state
            .inbox
            .lock()
            .unwrap()
            .begin(1, Duration::from_secs(30))
            .unwrap();
        let receiver = reportReceiver::alloc().set_ivars(Arc::downgrade(&state));
        let receiver: Retained<reportReceiver> = unsafe { msg_send![super(receiver), init] };
        macosReportResponses::deliverReports(&*receiver, id, 1, None);
        assert_eq!(
            state.inbox.lock().unwrap().take().err().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(
            state
                .inbox
                .lock()
                .unwrap()
                .begin(1, Duration::from_secs(30))
                .is_err()
        );
    }
    #[test]
    fn disposedReceiverIgnoresQueuedCallbacks() {
        newMacosReportInterfaces().unwrap();
        let state = Arc::new(clientState {
            connection: 0,
            disposed: AtomicBool::new(true),
            inbox: Mutex::new(reportInbox::new()),
        });
        let receiver = reportReceiver::alloc().set_ivars(Arc::downgrade(&state));
        let receiver: Retained<reportReceiver> = unsafe { msg_send![super(receiver), init] };
        state.inbox.lock().unwrap().close();
        macosReportResponses::deliverReports(&*receiver, 1, 0, None);
        callback(&Arc::downgrade(&state), |_, _| {
            panic!("disposed callback must not execute")
        });
        assert!(state.inbox.lock().unwrap().take().unwrap().is_none());
    }
    #[test]
    fn dataCopyRejectsErrorBodiesAndOversizeWithoutReturningNativeStorage() {
        let invalid = NSData::with_bytes(&[0; 32]);
        assert!(copyData(1, Some(&invalid)).is_err());
        assert!(copyData(0, None).unwrap().is_none());
        let large = NSData::with_bytes(&vec![0; crate::observe::reports::maxMacosReportBytes + 1]);
        assert!(copyData(0, Some(&large)).is_err());
        assert_eq!(copyData(0, Some(&invalid)).unwrap().unwrap(), vec![0; 32]);
        for domain in ["org.unifinet.fixture".to_string(), "x".repeat(257)] {
            let error = unsafe {
                NSError::errorWithDomain_code_userInfo(
                    &objc2_foundation::NSString::from_str(&domain),
                    4097,
                    None,
                )
            };
            let error = nativeError(&error);
            let native = error
                .get_ref()
                .unwrap()
                .downcast_ref::<macosXpcError>()
                .unwrap();
            assert_eq!(native.code, 4097);
            assert_eq!(
                native.domain.as_deref(),
                (domain.len() <= 256).then_some(domain.as_str())
            );
        }
        fn sendSync<T: Send + Sync>() {}
        sendSync::<clientState>();
        fn send<T: Send>() {}
        send::<macosReportClient>();
    }
}
