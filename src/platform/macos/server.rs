//! Owned signed listener with bounded admitted connections; no grants or launchd setup.
#![allow(non_snake_case, non_camel_case_types)]
use super::{macosReportRequests, newMacosReportInterfaces, newMacosXpcListener};
use crate::{
    observe::access::macosReportAccess,
    protocols::xpc::{
        macosReportStatus, macosXpcIdentity, maxMacosReportConnections, reportRequestGate,
    },
};
use block2::RcBlock;
use objc2::{
    AnyThread, DefinedClass, define_class, msg_send, rc::Retained, runtime::ProtocolObject,
};
use objc2_foundation::{
    NSError, NSObject, NSObjectProtocol, NSXPCConnection, NSXPCListener, NSXPCListenerDelegate,
};
use std::{
    cell::Cell,
    collections::BTreeMap,
    io,
    ptr::NonNull,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};
// Apple declares NSXPCConnection Sendable. Only this private retained connection is moved;
// configuration finishes on admission, pool mutation is locked, and native invalidation is unlocked.
// https://developer.apple.com/documentation/foundation/nsxpcconnection
struct retainedConnection(Retained<NSXPCConnection>);
// SAFETY: Apple's Sendable contract permits ownership transfer; no interface/listener is wrapped.
unsafe impl Send for retainedConnection {}
struct peerRecord {
    connection: retainedConnection,
    receiver: Retained<requestReceiver>,
    userId: u32,
    requests: reportRequestGate,
}
struct serverPool {
    nextId: Option<u64>,
    // None reserves a configuring connection so concurrent admissions count toward the bound.
    peers: BTreeMap<u64, Option<peerRecord>>,
}
struct serverState {
    listener: usize,
    access: Arc<macosReportAccess>,
    closed: AtomicBool,
    pool: Mutex<serverPool>,
}
impl serverState {
    fn reserve(&self) -> io::Result<u64> {
        let mut pool = self
            .pool
            .lock()
            .map_err(|_| io::Error::other("Report server poisoned"))?;
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::from(io::ErrorKind::NotConnected));
        }
        if pool.peers.len() >= maxMacosReportConnections {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        let id = pool
            .nextId
            .ok_or_else(|| io::Error::other("Report connection IDs exhausted"))?;
        pool.nextId = id.checked_add(1);
        pool.peers.insert(id, None);
        Ok(id)
    }
    fn remove(&self, id: u64, invalidate: bool) {
        let peer = self
            .pool
            .lock()
            .ok()
            .and_then(|mut pool| pool.peers.remove(&id).flatten());
        if let Some(peer) = peer {
            if invalidate {
                peer.connection.0.invalidate();
            }
        }
    }
    fn contains(&self, id: u64) -> bool {
        !self.closed.load(Ordering::Acquire)
            && self
                .pool
                .lock()
                .ok()
                .is_some_and(|pool| pool.peers.get(&id).is_some_and(Option::is_some))
    }
    fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        let peers = {
            let mut pool = self.pool.lock().unwrap_or_else(|error| error.into_inner());
            std::mem::take(&mut pool.peers)
        };
        for (_, peer) in peers {
            if let Some(peer) = peer {
                peer.connection.0.invalidate();
            }
        }
    }
}
fn boundary<T>(state: &serverState, fallback: T, action: impl FnOnce() -> T) -> T {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(action)) {
        Ok(result) => result,
        Err(payload) => {
            // A panic payload destructor may itself unwind across the native boundary.
            std::mem::forget(payload);
            state.shutdown();
            fallback
        }
    }
}
fn release(weak: &Weak<serverState>, id: u64, invalidate: bool) {
    if let Some(state) = weak.upgrade() {
        boundary(&state, (), || state.remove(id, invalidate));
    }
}
struct requestContext {
    server: Weak<serverState>,
    id: u64,
}
define_class!(
    #[unsafe(super = NSObject)]
    #[name = "unifinetReportRequestReceiver1"]
    #[ivars = requestContext]
    struct requestReceiver;
    unsafe impl NSObjectProtocol for requestReceiver {}
    unsafe impl macosReportRequests for requestReceiver {
        #[unsafe(method(requestReports:limit:))]
        fn requestReports(&self, requestId: u64, limit: u32) {
            let Some(state) = self.ivars().server.upgrade() else {
                return;
            };
            boundary(&state, (), || self.serve(&state, requestId, limit));
        }
    }
);
impl requestReceiver {
    fn serve(&self, state: &serverState, requestId: u64, limit: u32) {
        let Some(connection) = NSXPCConnection::currentConnection() else {
            state.remove(self.ivars().id, true);
            return;
        };
        let id = self.ivars().id;
        let admitted = state.pool.lock().ok().is_some_and(|mut pool| {
            if state.closed.load(Ordering::Acquire) {
                return false;
            }
            let Some(Some(peer)) = pool.peers.get_mut(&id) else {
                return false;
            };
            std::ptr::eq(&*peer.connection.0, &*connection)
                && std::ptr::eq(&*peer.receiver, self)
                && peer.userId == connection.effectiveUserIdentifier()
                && peer.requests.admit(requestId, limit, Instant::now())
        });
        if !admitted {
            state.remove(id, true);
            return;
        }
        // Native current-caller context is still present; grants are checked anew for every page.
        let (status, data) = match state.access.getPage(limit as usize) {
            Ok(page) => match page.toNativeData() {
                Ok(data) => (macosReportStatus::success, Some(data)),
                Err(_) => (macosReportStatus::internalError, None),
            },
            Err(error) => (
                match error.kind() {
                    io::ErrorKind::PermissionDenied => macosReportStatus::denied,
                    io::ErrorKind::InvalidInput => macosReportStatus::invalidRequest,
                    io::ErrorKind::NotConnected => macosReportStatus::unavailable,
                    _ => macosReportStatus::internalError,
                },
                None,
            ),
        };
        if !state.contains(id) {
            return;
        }
        let weak = self.ivars().server.clone();
        let failed = RcBlock::new(move |_: NonNull<NSError>| release(&weak, id, true));
        let proxy = connection.remoteObjectProxyWithErrorHandler(&failed);
        // The private connection's remote interface is fixed to the response protocol.
        unsafe {
            let _: () = msg_send![&*proxy, deliverReports: requestId, status: status as u32, data: data.as_deref()];
        }
    }
}
define_class!(
    #[unsafe(super = NSObject)]
    #[name = "unifinetReportServerDelegate1"]
    #[ivars = Weak<serverState>]
    struct serverDelegate;
    unsafe impl NSObjectProtocol for serverDelegate {}
    unsafe impl NSXPCListenerDelegate for serverDelegate {
        #[unsafe(method(listener:shouldAcceptNewConnection:))]
        fn listener_shouldAcceptNewConnection(&self, listener: &NSXPCListener, connection: &NSXPCConnection) -> bool {
            self.ivars().upgrade().is_some_and(|state| {
                let reserved = Cell::new(None);
                let accepted = boundary(&state, false, || self.accept(&state, listener, connection, &reserved));
                if !accepted {
                    if let Some(id) = reserved.get() { state.remove(id, true); }
                }
                accepted
            })
        }
    }
);
impl serverDelegate {
    fn accept(
        &self,
        state: &Arc<serverState>,
        listener: &NSXPCListener,
        connection: &NSXPCConnection,
        reserved: &Cell<Option<u64>>,
    ) -> bool {
        if listener as *const NSXPCListener as usize != state.listener
            || state.closed.load(Ordering::Acquire)
        {
            return false;
        }
        let userId = connection.effectiveUserIdentifier();
        if state.access.authorizeReader(userId).is_err() {
            return false;
        }
        let Ok(id) = state.reserve() else {
            return false;
        };
        reserved.set(Some(id));
        let Ok(interfaces) = newMacosReportInterfaces() else {
            return false;
        };
        let receiver = requestReceiver::alloc().set_ivars(requestContext {
            server: Arc::downgrade(state),
            id,
        });
        let receiver: Retained<requestReceiver> = unsafe { msg_send![super(receiver), init] };
        connection.setExportedInterface(Some(&interfaces.requests));
        connection.setRemoteObjectInterface(Some(&interfaces.responses));
        // The concrete receiver implements exactly the configured request protocol.
        unsafe {
            connection.setExportedObject(Some(&receiver));
        }
        let weak = Arc::downgrade(state);
        let interrupted = RcBlock::new(move || release(&weak, id, true));
        connection.setInterruptionHandler(Some(&interrupted));
        let weak = Arc::downgrade(state);
        let invalidated = RcBlock::new(move || release(&weak, id, false));
        connection.setInvalidationHandler(Some(&invalidated));
        {
            let Ok(mut pool) = state.pool.lock() else {
                return false;
            };
            if state.closed.load(Ordering::Acquire) || !pool.peers.contains_key(&id) {
                return false;
            }
            pool.peers.insert(
                id,
                Some(peerRecord {
                    connection: retainedConnection(Retained::from(connection)),
                    receiver,
                    userId,
                    requests: reportRequestGate::new(),
                }),
            );
        }
        connection.resume();
        if !state.contains(id) {
            connection.invalidate();
            return false;
        }
        true
    }
}
/// Owns the listener/delegate and all admitted connections. Closing does not revoke shared grants
/// or disable filtering; it stops new admission, invalidates peers and releases pinned receivers.
pub struct macosReportServer {
    listener: Retained<NSXPCListener>,
    delegate: Option<Retained<serverDelegate>>,
    state: Arc<serverState>,
    closed: bool,
}
/// Activates a private Mach-service listener with native incoming signing enforcement. The host
/// provisions launchd/entitlements, keeps its native event loop alive, and separately authorizes
/// all reader-grant changes. No user, including root, gains a grant from this constructor.
/// At most eight connections (including configuring peers); each allows one request per250ms.
/// Bad/repeated IDs, wrong context or excessive request rate disconnect before draining data.
pub fn newMacosReportServer(
    service: &str,
    peer: &macosXpcIdentity,
    access: Arc<macosReportAccess>,
) -> io::Result<macosReportServer> {
    newMacosReportInterfaces()?;
    let listener = newMacosXpcListener(service, peer)?;
    let state = Arc::new(serverState {
        listener: Retained::as_ptr(&listener) as usize,
        access,
        closed: AtomicBool::new(false),
        pool: Mutex::new(serverPool {
            nextId: Some(1),
            peers: BTreeMap::new(),
        }),
    });
    let delegate = serverDelegate::alloc().set_ivars(Arc::downgrade(&state));
    let delegate: Retained<serverDelegate> = unsafe { msg_send![super(delegate), init] };
    listener.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
    let server = macosReportServer {
        listener,
        delegate: Some(delegate),
        state,
        closed: false,
    };
    server.listener.activate();
    Ok(server)
}
impl macosReportServer {
    /// Idempotent local shutdown. An already admitted read/queued native reply cannot be recalled;
    /// this is not native queue-quiescence, remote filter shutdown or source-delivery proof.
    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.state.shutdown();
        self.listener.setDelegate(None);
        self.listener.invalidate();
        self.delegate = None;
    }
}
impl Drop for macosReportServer {
    fn drop(&mut self) {
        self.close();
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    fn newState() -> Arc<serverState> {
        let reports = Arc::new(crate::observe::reports::macosFilterReports::new(2, None).unwrap());
        reports.push(crate::observe::reports::macosFlowReport {
            event: 3,
            action: 1,
            flowId: None,
            appIdentifier: None,
            direction: None,
            socketFamily: None,
            socketType: None,
            socketProtocol: None,
            localEndpoint: None,
            remoteEndpoint: None,
            nativeByteCounts: Some((19, 31)),
        });
        Arc::new(serverState {
            listener: 0,
            access: Arc::new(crate::observe::access::newMacosReportAccess(reports)),
            closed: AtomicBool::new(false),
            pool: Mutex::new(serverPool {
                nextId: Some(1),
                peers: BTreeMap::new(),
            }),
        })
    }
    #[test]
    fn reservationsAreBoundedReleasedAndNeverReused() {
        let state = newState();
        let ids: Vec<_> = (0..maxMacosReportConnections)
            .map(|_| state.reserve().unwrap())
            .collect();
        assert_eq!(
            state.reserve().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        state.remove(ids[0], false);
        assert!(state.reserve().unwrap() > *ids.last().unwrap());
        state.shutdown();
        assert!(state.pool.lock().unwrap().peers.is_empty());
        assert_eq!(
            state.reserve().unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        let exhausted = newState();
        exhausted.pool.lock().unwrap().nextId = Some(u64::MAX);
        assert_eq!(exhausted.reserve().unwrap(), u64::MAX);
        exhausted.remove(u64::MAX, false);
        assert!(exhausted.reserve().is_err());
        exhausted.shutdown();
        fn sendSync<T: Send + Sync>() {}
        sendSync::<serverState>();
    }
    #[test]
    fn requestWithoutNativeContextCannotDrainExplicitlyGrantedSource() {
        newMacosReportInterfaces().unwrap();
        let state = newState();
        state.access.replaceReaders(1, &[0]).unwrap();
        let id = state.reserve().unwrap();
        let receiver = requestReceiver::alloc().set_ivars(requestContext {
            server: Arc::downgrade(&state),
            id,
        });
        let receiver: Retained<requestReceiver> = unsafe { msg_send![super(receiver), init] };
        macosReportRequests::requestReports(&*receiver, 1, 1);
        assert_eq!(state.access.readForUser(0, 1).unwrap().reports.len(), 1);
        state.shutdown();
    }
}
