//! Narrow ownership transfer for the one native class Apple documents as Sendable.
use objc2::rc::Retained;
use objc2_foundation::NSXPCConnection;
#[allow(non_camel_case_types)]
pub(super) struct retainedConnection(pub(super) Retained<NSXPCConnection>);
// SAFETY: Apple's NSXPCConnection Sendable contract permits ownership transfer. Only this
// class is wrapped, not listeners/interfaces. Configuration finishes before transfer; client
// access is serialized and native sends/invalidation hold no callback-state or server-pool lock.
// https://developer.apple.com/documentation/foundation/nsxpcconnection
unsafe impl Send for retainedConnection {}
impl std::ops::Deref for retainedConnection {
    type Target = NSXPCConnection;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
