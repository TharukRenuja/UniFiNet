//! Retained native packets stay in one bounded queue, never in timer closures.
#![allow(non_snake_case, non_camel_case_types)]
use super::packetProvider::providerReference;
use crate::control::packetPacing::{packetPacing, packetPacingRelease};
use objc2::rc::Retained;
use objc2_network_extension::NEPacket;
use std::{
    io,
    sync::Arc,
    time::{Duration, Instant},
};

pub(super) struct retainedPacket(pub(super) Retained<NEPacket>);
// Apple's NEPacket header explicitly documents thread-safe instances.
unsafe impl Send for retainedPacket {}

pub(super) struct delayState {
    pub(super) queue: Option<packetPacing<retainedPacket>>,
    pub(super) generation: Arc<()>,
    pub(super) timerPending: bool,
    pub(super) target: Option<(providerReference, Arc<()>)>,
}
impl delayState {
    pub(super) fn new() -> Self {
        Self {
            queue: None,
            generation: Arc::new(()),
            timerPending: false,
            target: None,
        }
    }
    pub(super) fn configure(
        &mut self,
        rate: u64,
        count: usize,
        bytes: u64,
        residence: Duration,
    ) -> io::Result<()> {
        let queue = packetPacing::new(rate, count, bytes, residence)?;
        self.reset();
        self.queue = Some(queue);
        Ok(())
    }
    pub(super) fn replace(&mut self, queue: Option<packetPacing<retainedPacket>>) {
        self.reset();
        self.queue = queue;
    }
    pub(super) fn reset(&mut self) {
        if let Some(queue) = &mut self.queue {
            queue.clear();
        }
        self.generation = Arc::new(());
        self.target = None;
        // dispatch_after cannot cancel. Preserve this flag until the old job runs,
        // so repeated policy changes cannot accumulate unbounded stale timer jobs.
    }
    pub(super) fn nextTimer(&mut self) -> Option<(Arc<()>, Duration)> {
        if self.timerPending {
            return None;
        }
        let deadline = self.queue.as_ref()?.nextDeadline()?;
        self.timerPending = true;
        Some((
            self.generation.clone(),
            deadline.saturating_duration_since(Instant::now()),
        ))
    }
    pub(super) fn release(
        &mut self,
        generation: &Arc<()>,
        now: Instant,
    ) -> Option<packetPacingRelease<retainedPacket>> {
        self.timerPending = false;
        if !Arc::ptr_eq(generation, &self.generation) {
            return None;
        }
        self.queue.as_mut()?.popReady(now)
    }
}

#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn resetInvalidatesQueuedGenerationWithoutAccumulatingTimers() {
        let mut state = delayState::new();
        state
            .configure(1000, 2, 1000, Duration::from_secs(1))
            .unwrap();
        let old = state.generation.clone();
        state.timerPending = true;
        state.reset();
        assert!(!Arc::ptr_eq(&old, &state.generation));
        assert!(state.timerPending);
        assert!(state.nextTimer().is_none());
        assert!(state.release(&old, Instant::now()).is_none());
        assert!(!state.timerPending);
        assert_eq!(state.queue.as_ref().unwrap().pendingPackets(), 0);
    }
    #[test]
    fn rejectedConfigurationPreservesExistingGeneration() {
        let mut state = delayState::new();
        state
            .configure(1000, 2, 1000, Duration::from_secs(1))
            .unwrap();
        let generation = state.generation.clone();
        assert!(state.configure(0, 2, 1000, Duration::from_secs(1)).is_err());
        assert!(Arc::ptr_eq(&generation, &state.generation));
        assert!(state.queue.is_some());
    }
}
