//! Observation-driven retirement; host retains image trust, native scope and writer serialization.
#![allow(non_camel_case_types, non_snake_case)]
use super::flows::{flowPolicyState, policyRequestRevocation};
use crate::observe::executions::{executionGuard, executionSnapshot};
use std::{fmt, io};

/// Memory and the request gate were withdrawn before the native callback was attempted.
/// Either failure may retain native detail. No rollback or automatic retry is implied.
#[derive(Debug)]
pub struct executionPolicyError {
    pub observationError: Option<io::Error>,
    pub retirementError: Option<io::Error>,
}
impl fmt::Display for executionPolicyError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str("Execution policy retirement needs reconciliation")
    }
}
impl std::error::Error for executionPolicyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.retirementError
            .as_ref()
            .or(self.observationError.as_ref())
            .map(|error| error as &(dyn std::error::Error + 'static))
    }
}
/// Retires the exact host-bound scope on observed exec change or unavailable evidence.
/// Requests close and memory withdraws at its existing watermark BEFORE native retirement.
/// The callback must idempotently reconcile the same authorized native scope and acknowledge
/// completion; submission alone is insufficient. Errors can follow partial native effects.
/// Hold image/grant/native-writer synchronization throughout; call with Err on unknown scope,
/// exit or source failure. Already retired guards still request reconciliation on every call.
/// False supplies no authorization or hard exec/enforcement barrier. Existing flows, inherited
/// sockets, independent durable authority and future regrant remain explicit host obligations.
pub fn retireExecutionPolicy(
    guard: &mut executionGuard,
    snapshot: io::Result<&executionSnapshot>,
    requests: &policyRequestRevocation,
    current: &mut flowPolicyState,
    retireNative: impl FnOnce() -> io::Result<()>,
) -> Result<bool, executionPolicyError> {
    let observationError = match guard.retireIfChanged(snapshot) {
        Ok(false) => return Ok(false),
        Ok(true) => None,
        Err(error) => Some(error),
    };
    retirePolicy(observationError, requests, current, retireNative)
}
pub(super) fn retirePolicy(
    observationError: Option<io::Error>,
    requests: &policyRequestRevocation,
    current: &mut flowPolicyState,
    retireNative: impl FnOnce() -> io::Result<()>,
) -> Result<bool, executionPolicyError> {
    requests.revoke();
    current.withdraw();
    let retirementError = retireNative().err();
    if observationError.is_some() || retirementError.is_some() {
        Err(executionPolicyError {
            observationError,
            retirementError,
        })
    } else {
        Ok(true)
    }
}
