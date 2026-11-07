//! Ordered policy publication. The host supplies trusted revision custody and native enforcement.
#![allow(non_snake_case, non_camel_case_types)]
use super::{
    flows::{flowPolicyState, flowPolicyUpdate},
    storage::{policyFile, recoverPolicyState},
};
use std::{fmt, io};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum policyRecoveryPhase {
    /// This operation has attempted no writes, anchor change or native installation.
    validation,
    /// Staging was attempted and may be visible; anchor and native installation were not attempted.
    staging,
    /// Anchor advancement was attempted and may have succeeded; native installation was not attempted.
    anchor,
    /// Native installation was attempted and may have partially or completely changed enforcement.
    installation,
    /// Installation acknowledged success; committed replacement was attempted and may be visible.
    promotion,
}

/// The phase describes attempted effects, not rollback. The retained error may contain host detail.
#[derive(Debug)]
pub struct policyRecoveryError {
    pub phase: policyRecoveryPhase,
    pub error: io::Error,
}
impl fmt::Display for policyRecoveryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Policy recovery operation failed during {:?}",
            self.phase
        )
    }
}
impl std::error::Error for policyRecoveryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}
fn failure(phase: policyRecoveryPhase, error: io::Error) -> policyRecoveryError {
    policyRecoveryError { phase, error }
}
fn validateBindings(
    committedBinding: &[u8],
    stagedBinding: &[u8],
) -> Result<(), policyRecoveryError> {
    if committedBinding == stagedBinding
        || !(1..=4096).contains(&committedBinding.len())
        || !(1..=4096).contains(&stagedBinding.len())
    {
        return Err(invalid(
            "Policy bindings must be distinct and contain 1..=4096 bytes",
        ));
    }
    Ok(())
}
fn invalid(message: &'static str) -> policyRecoveryError {
    failure(
        policyRecoveryPhase::validation,
        io::Error::new(io::ErrorKind::InvalidInput, message),
    )
}

/// Stage, advance the independently trusted anchor, install, then promote an authorized update.
/// The host holds both file locks and serializes anchor and native writers for the entire call.
/// `advanceAnchor(expected, next)` must durably compare-and-swap that authority; an error may
/// already have advanced it. Never blindly retry, roll back the anchor or replace staging then.
/// `installPolicy` must idempotently reconcile the exact host-owned native scope, including revoke.
/// Acknowledgement must mean installation completed; asynchronous submission alone is insufficient.
/// Every update, including revocation, needs a strictly newer revision. An interrupted anchored
/// staging record must first be reconciled with `restorePolicy`, so a new stage cannot erase it.
/// No callback supplies authentication automatically. File durability remains platform-dependent;
/// Windows replacement does not promise directory durability through power loss.
#[expect(
    clippy::too_many_arguments,
    reason = "Preserve public call sites and explicit checkpoint/authority bindings"
)]
pub fn commitPolicy(
    committed: &mut policyFile,
    staged: &mut policyFile,
    update: flowPolicyUpdate,
    trustedRevision: u64,
    key: &[u8; 32],
    committedBinding: &[u8],
    stagedBinding: &[u8],
    mut advanceAnchor: impl FnMut(u64, u64) -> io::Result<()>,
    mut installPolicy: impl FnMut(&flowPolicyUpdate) -> io::Result<()>,
) -> Result<flowPolicyState, policyRecoveryError> {
    validateBindings(committedBinding, stagedBinding)?;
    if update.revision() <= trustedRevision {
        return Err(invalid("Policy update needs a strictly newer revision"));
    }
    let mut state = if trustedRevision == 0 {
        for (file, binding) in [(&*committed, committedBinding), (&*staged, stagedBinding)] {
            match file.read(key, binding) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(failure(policyRecoveryPhase::validation, error)),
                Ok(_) => return Err(invalid("Policy bootstrap requires both checkpoints absent")),
            }
        }
        flowPolicyState::default()
    } else {
        let state = recoverPolicyState(
            committed,
            staged,
            trustedRevision,
            key,
            committedBinding,
            stagedBinding,
        )
        .map_err(|error| failure(policyRecoveryPhase::validation, error))?;
        let current = committed
            .read(key, committedBinding)
            .map_err(|error| failure(policyRecoveryPhase::validation, error))?;
        if current.revision() != trustedRevision {
            return Err(invalid("Restore anchored staging before publishing again"));
        }
        state
    };
    state
        .apply(update)
        .map_err(|error| failure(policyRecoveryPhase::validation, error))?;
    let checkpoint = state
        .checkpoint()
        .ok_or_else(|| invalid("Policy update produced no checkpoint"))?;
    staged
        .replace(&checkpoint, key, stagedBinding)
        .map_err(|error| failure(policyRecoveryPhase::staging, error))?;
    advanceAnchor(trustedRevision, state.revision())
        .map_err(|error| failure(policyRecoveryPhase::anchor, error))?;
    installPolicy(&checkpoint)
        .map_err(|error| failure(policyRecoveryPhase::installation, error))?;
    committed
        .replace(&checkpoint, key, committedBinding)
        .map_err(|error| failure(policyRecoveryPhase::promotion, error))?;
    Ok(state)
}

/// Reinstall the exact anchored checkpoint, then promote it without changing the anchor.
/// Both checkpoint files must authenticate. The host must first reread its independent anchor,
/// retain both writer locks and serialize anchor/native writers through completion. Installation
/// must idempotently reconcile the exact host-owned scope, including revoke. An error can leave
/// native changes or a visible committed replacement; phase does not imply rollback.
/// This cannot recover missing anchored ciphertext or establish native revision/key custody.
pub fn restorePolicy(
    committed: &mut policyFile,
    staged: &mut policyFile,
    trustedRevision: u64,
    key: &[u8; 32],
    committedBinding: &[u8],
    stagedBinding: &[u8],
    mut installPolicy: impl FnMut(&flowPolicyUpdate) -> io::Result<()>,
) -> Result<flowPolicyState, policyRecoveryError> {
    validateBindings(committedBinding, stagedBinding)?;
    let state = recoverPolicyState(
        committed,
        staged,
        trustedRevision,
        key,
        committedBinding,
        stagedBinding,
    )
    .map_err(|error| failure(policyRecoveryPhase::validation, error))?;
    let checkpoint = state
        .checkpoint()
        .ok_or_else(|| invalid("Anchored policy produced no checkpoint"))?;
    installPolicy(&checkpoint)
        .map_err(|error| failure(policyRecoveryPhase::installation, error))?;
    committed
        .replace(&checkpoint, key, committedBinding)
        .map_err(|error| failure(policyRecoveryPhase::promotion, error))?;
    Ok(state)
}

/// Consumes one exact request approval before invoking the existing durable commit sequence.
/// Host holds native grant/scope/revision synchronization and both writer locks throughout;
/// callbacks/bindings/key/anchor must belong to this authenticated session's trusted scope.
/// Native identity/grants must be rechecked after prompting and immediately before this call.
/// Memory publishes only after promotion succeeds. Any commit error closes the request gate;
/// after attempted effects, memory becomes unavailable at its old watermark until restoration.
/// This does not roll back native/file/anchor effects. Reread the independent durable anchor
/// and use restorePolicy before accepting a fresh connection or attempting another commit.
/// Native prompt, anchor custody, installer and endpoint deployment remain host responsibilities.
#[cfg(feature = "hostPolicy")]
#[expect(
    clippy::too_many_arguments,
    reason = "Preserve public call sites and explicit request/checkpoint authority"
)]
pub fn commitApprovedRequest(
    session: &mut super::flows::policyRequestSession,
    request: super::flows::policyRequest,
    ticket: &super::flows::policyTicket,
    nativePrincipal: &[u8],
    current: &mut flowPolicyState,
    committed: &mut policyFile,
    staged: &mut policyFile,
    key: &[u8; 32],
    committedBinding: &[u8],
    stagedBinding: &[u8],
    advanceAnchor: impl FnMut(u64, u64) -> io::Result<()>,
    installPolicy: impl FnMut(&flowPolicyUpdate) -> io::Result<()>,
) -> Result<(), policyRecoveryError> {
    let update = match session.takeApproved(request, ticket, nativePrincipal, current) {
        Ok(update) => update,
        Err(error) => {
            let _ = session.revoke();
            return Err(failure(policyRecoveryPhase::validation, error));
        }
    };
    match commitPolicy(
        committed,
        staged,
        update,
        current.revision(),
        key,
        committedBinding,
        stagedBinding,
        advanceAnchor,
        installPolicy,
    ) {
        Ok(state) => {
            *current = state;
            Ok(())
        }
        Err(error) => {
            // Closing the gate occurs before any possible revocation bookkeeping failure.
            let _ = session.revoke();
            if error.phase != policyRecoveryPhase::validation && current.revision() != 0 {
                // Equal-revision revocation clears publication without guessing the durable anchor.
                let _ = current.revoke(current.revision());
            }
            Err(error)
        }
    }
}

/// Withdraw publication before restoring native enforcement and publish only after promotion.
/// A stale trusted revision is rejected without native or file effects, but still withdraws
/// publication. The in-memory watermark never moves backwards, including on failure.
/// Host must close/revoke request sessions first and retain the same locks and authority
/// guarantees as restorePolicy. This supplies neither anchor custody nor native rollback.
#[expect(
    clippy::too_many_arguments,
    reason = "Preserve public call sites and explicit checkpoint/authority bindings"
)]
pub fn restorePublishedPolicy(
    current: &mut flowPolicyState,
    committed: &mut policyFile,
    staged: &mut policyFile,
    trustedRevision: u64,
    key: &[u8; 32],
    committedBinding: &[u8],
    stagedBinding: &[u8],
    installPolicy: impl FnMut(&flowPolicyUpdate) -> io::Result<()>,
) -> Result<(), policyRecoveryError> {
    let previousRevision = current.revision();
    if previousRevision != 0 {
        current
            .revoke(previousRevision)
            .map_err(|error| failure(policyRecoveryPhase::validation, error))?;
    }
    if trustedRevision < previousRevision {
        return Err(invalid(
            "Trusted revision is older than the in-memory watermark",
        ));
    }
    *current = restorePolicy(
        committed,
        staged,
        trustedRevision,
        key,
        committedBinding,
        stagedBinding,
        installPolicy,
    )?;
    Ok(())
}
