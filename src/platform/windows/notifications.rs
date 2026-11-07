//! Bounded native callback delivery; callback memory outlives native registration.
#![allow(non_snake_case, non_camel_case_types)]
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc::{Receiver, SyncSender, sync_channel},
};
use windows_sys::core::GUID;
pub(super) struct notificationState<event> {
    pub(super) target: GUID,
    sender: SyncSender<event>,
    lost: AtomicBool,
}
impl<event> notificationState<event> {
    pub(super) fn new(target: GUID) -> (Box<Self>, Receiver<event>) {
        let (sender, receiver) = sync_channel(8);
        (
            Box::new(Self {
                target,
                sender,
                lost: AtomicBool::new(false),
            }),
            receiver,
        )
    }
    pub(super) fn lost(&self) -> bool {
        self.lost.load(Ordering::Acquire)
    }
    pub(super) fn send(&self, value: event) {
        if self.sender.try_send(value).is_err() {
            self.lost.store(true, Ordering::Release);
        }
    }
}
/// Successful close also unregisters; failed unregister AND close retain callback memory.
pub(super) fn teardownPolicy(unregister: u32, close: u32) -> (Option<i32>, bool) {
    (
        (close != 0).then_some(close as i32),
        unregister != 0 && close != 0,
    )
}

#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn callbackMemoryOnlyRetainedWhenBothTeardownCallsFail() {
        for (unregister, close, expected) in [
            (0, 0, (None, false)),
            (5, 0, (None, false)),
            (0, 6, (Some(6), false)),
            (5, 6, (Some(6), true)),
        ] {
            assert_eq!(teardownPolicy(unregister, close), expected);
        }
    }
}
