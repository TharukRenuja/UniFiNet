//! Conservative lifetime/image/exec invalidation; native identity association remains explicit.
#![allow(non_camel_case_types, non_snake_case)]
use super::{
    executions::{executionPolicyError, retirePolicy},
    flows::{flowPolicyState, policyRequestRevocation},
};
use crate::{
    observe::executions::{executionGuard, executionSnapshot},
    system::processes::{processHandle, processIdentity, processImageReference},
};
use std::io;

/// Caller-confirmed association across the native exec and process-handle identity bases.
/// This assertion is not native verification, a PID-namespace conversion or signer trust.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum executionProcessBinding {
    unknown,
    sameProcessInstance,
}

/// Retains process/image evidence and a permanent invalidation latch, not an enforcement grant.
pub struct executionScope {
    handle: processHandle,
    image: processImageReference,
    guard: executionGuard,
}
impl executionScope {
    /// Caller must establish that this guard and handle name the same process instance using
    /// their native PID namespace/start bases; equal PID numbers or rounded ticks do not prove it.
    /// Unknown binding, mismatched image/handle, retired guard, exit or changed image rejects
    /// construction. Passing these checks supplies no atomic exec/image binding or authorization.
    pub fn new(
        handle: processHandle,
        image: processImageReference,
        guard: executionGuard,
        binding: executionProcessBinding,
    ) -> io::Result<Self> {
        if binding != executionProcessBinding::sameProcessInstance
            || handle.identity() != image.identity()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Executable scope needs a confirmed process association",
            ));
        }
        if guard.isRetired() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Exec guard is retired",
            ));
        }
        if !handle.isRunning()? {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Process has exited",
            ));
        }
        if !image.refersToSameFile(&handle.pinImage()?)? {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Process image changed before scope creation",
            ));
        }
        Ok(Self {
            handle,
            image,
            guard,
        })
    }
    pub fn identity(&self) -> &processIdentity {
        self.handle.identity()
    }
    pub fn image(&self) -> &processImageReference {
        &self.image
    }
    pub fn isRetired(&self) -> bool {
        self.guard.isRetired()
    }
    pub fn invalidate(&mut self) {
        self.guard.invalidate();
    }

    /// Retires on exec/source invalidation, process exit, image change or any native failure.
    /// Native errors are returned unchanged; they are never normalized to an observed exit.
    /// False reports no sampled invalidation, not authorization or uninterrupted membership.
    /// Caller must invalidate on unknown cgroup membership; these sequential samples can race.
    pub fn check(&mut self, snapshot: io::Result<&executionSnapshot>) -> io::Result<bool> {
        let result = (|| {
            if self.guard.retireIfChanged(snapshot)? || !self.handle.isRunning()? {
                return Ok(true);
            }
            Ok(!self.image.refersToSameFile(&self.handle.pinImage()?)?)
        })();
        if !matches!(result, Ok(false)) {
            self.guard.invalidate();
        }
        result
    }
    /// Same withdrawal-before-native ordering as retireExecutionPolicy, including on read error.
    /// Host retains scope/grant/writer synchronization and idempotent native reconciliation.
    /// Callback failures can follow partial effects; dropping this scope performs no retirement.
    pub fn retirePolicy(
        &mut self,
        snapshot: io::Result<&executionSnapshot>,
        requests: &policyRequestRevocation,
        current: &mut flowPolicyState,
        retireNative: impl FnOnce() -> io::Result<()>,
    ) -> Result<bool, executionPolicyError> {
        let error = match self.check(snapshot) {
            Ok(false) => return Ok(false),
            Ok(true) => None,
            Err(error) => Some(error),
        };
        retirePolicy(error, requests, current, retireNative)
    }
    /// Releases retained references only; caller coordinates native policy cleanup separately.
    pub fn close(self) {}
}
