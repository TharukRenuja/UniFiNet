//! Write-ahead reservations. Recovering burns outstanding leases; it never refunds allowance.
#![allow(non_snake_case, non_camel_case_types)]
use super::{
    ledgerStorage::ledgerFile,
    quotaLedger::{quotaLease, quotaLedger},
};
use std::{fmt, io};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum quotaRecoveryPhase {
    /// No writes or callbacks attempted.
    validation,
    /// Staged replacement attempted; it may be visible.
    staging,
    /// Independent durable compare-and-swap attempted; it may have succeeded.
    anchor,
    /// Anchor acknowledged; committed replacement attempted and may be visible.
    promotion,
    /// Both replacements and anchor acknowledged; grant attempted and may have succeeded.
    grant,
}
#[derive(Debug)]
pub struct quotaRecoveryError {
    pub phase: quotaRecoveryPhase,
    pub error: io::Error,
}
impl fmt::Display for quotaRecoveryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Quota reservation failed during {:?}",
            self.phase
        )
    }
}
impl std::error::Error for quotaRecoveryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}
fn failure(phase: quotaRecoveryPhase, error: io::Error) -> quotaRecoveryError {
    quotaRecoveryError { phase, error }
}
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Authenticate both present files, including stale proposals, and select only the exact anchor.
/// The epoch is independently supplied by the host. A newer stage is never an authority fallback.
/// This performs no writes, grant or native restore. Outstanding leases must be treated as spent.
/// Hold both writer locks and serialize the independent anchor for the entire call.
pub fn recoverQuotaLedger(
    committed: &ledgerFile,
    staged: &ledgerFile,
    trustedRevision: u64,
    expectedEpoch: &[u8; 16],
    key: &[u8; 32],
    committedBinding: &[u8],
    stagedBinding: &[u8],
) -> io::Result<quotaLedger> {
    if trustedRevision == 0
        || *expectedEpoch == [0; 16]
        || committedBinding == stagedBinding
        || !(1..=4096).contains(&committedBinding.len())
        || !(1..=4096).contains(&stagedBinding.len())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Recovery requires a nonzero anchor and epoch, and distinct bounded bindings",
        ));
    }
    fn read(file: &ledgerFile, key: &[u8; 32], binding: &[u8]) -> io::Result<Option<quotaLedger>> {
        match file.read(key, binding) {
            Ok(ledger) => Ok(Some(ledger)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }
    let committed = read(committed, key, committedBinding)?;
    let staged = read(staged, key, stagedBinding)?;
    for ledger in [&committed, &staged].into_iter().flatten() {
        if ledger.epoch() != *expectedEpoch {
            return Err(invalid("Ledger accounting epoch mismatch"));
        }
    }
    if committed
        .as_ref()
        .is_some_and(|ledger| ledger.revision() > trustedRevision)
    {
        return Err(invalid("Committed ledger is ahead of the trusted anchor"));
    }
    if let (Some(left), Some(right)) = (&committed, &staged) {
        if left.revision() == right.revision() && left != right {
            return Err(invalid("Same-revision ledgers conflict"));
        }
        if left.revision() != right.revision() {
            let (older, newer) = if left.revision() < right.revision() {
                (left, right)
            } else {
                (right, left)
            };
            if older.rows().len() != newer.rows().len()
                || older
                    .rows()
                    .iter()
                    .zip(newer.rows())
                    .any(|(before, after)| {
                        before.endpoint() != after.endpoint()
                            || before.budgetBytes() != after.budgetBytes()
                            || before.reservedBytes() > after.reservedBytes()
                    })
            {
                return Err(invalid(
                    "Ledger history changes scope, budget or decreases reservations within an epoch",
                ));
            }
        }
    }
    committed
        .filter(|ledger| ledger.revision() == trustedRevision)
        .or_else(|| staged.filter(|ledger| ledger.revision() == trustedRevision))
        .ok_or_else(|| invalid("No ledger matches the trusted anchor"))
}

/// Reserve, stage, durably advance the anchor, promote, then grant exactly once.
/// Before the first reservation, the host explicitly initializes a committed ledger and its
/// independent durable anchor. No bootstrap or epoch reset happens here. Host must hold both
/// locks, serialize every anchor/native writer and quiesce/acknowledge the old native scope.
/// `advanceAnchor` durably compares expected/next; an error may already have advanced authority.
/// `grant` must install only this lease and acknowledge completion. An error may already have
/// granted it: never retry that lease, refund it, restore it after restart or infer rollback.
/// On recovery, promote an exact anchored stage explicitly before reserving again. Filesystem
/// durability follows ledgerFile; Windows replacement does not promise power-loss durability.
#[expect(
    clippy::too_many_arguments,
    reason = "Preserve public call sites and explicit epoch/checkpoint/grant bindings"
)]
pub fn commitQuotaReservation(
    committed: &mut ledgerFile,
    staged: &mut ledgerFile,
    trustedRevision: u64,
    expectedEpoch: &[u8; 16],
    index: usize,
    amount: u64,
    key: &[u8; 32],
    committedBinding: &[u8],
    stagedBinding: &[u8],
    advanceAnchor: impl FnOnce(u64, u64) -> io::Result<()>,
    grant: impl FnOnce(&quotaLease) -> io::Result<()>,
) -> Result<quotaLedger, quotaRecoveryError> {
    let current = recoverQuotaLedger(
        committed,
        staged,
        trustedRevision,
        expectedEpoch,
        key,
        committedBinding,
        stagedBinding,
    )
    .map_err(|error| failure(quotaRecoveryPhase::validation, error))?;
    let published = committed
        .read(key, committedBinding)
        .map_err(|error| failure(quotaRecoveryPhase::validation, error))?;
    if published.revision() != trustedRevision {
        return Err(failure(
            quotaRecoveryPhase::validation,
            invalid("Promote anchored staging before a new reservation"),
        ));
    }
    let (next, lease) = current
        .reserve(index, amount)
        .map_err(|error| failure(quotaRecoveryPhase::validation, error))?;
    staged
        .replace(&next, key, stagedBinding)
        .map_err(|error| failure(quotaRecoveryPhase::staging, error))?;
    advanceAnchor(trustedRevision, next.revision())
        .map_err(|error| failure(quotaRecoveryPhase::anchor, error))?;
    committed
        .replace(&next, key, committedBinding)
        .map_err(|error| failure(quotaRecoveryPhase::promotion, error))?;
    grant(&lease).map_err(|error| failure(quotaRecoveryPhase::grant, error))?;
    Ok(next)
}

/// Promote only the exact independently anchored ledger. Never grants or reconstructs a lease.
/// The host retains both writer locks and serializes trusted authority through completion.
/// An error may follow a visible replacement; reread authority and reconcile, never infer rollback.
pub fn promoteQuotaLedger(
    committed: &mut ledgerFile,
    staged: &ledgerFile,
    trustedRevision: u64,
    expectedEpoch: &[u8; 16],
    key: &[u8; 32],
    committedBinding: &[u8],
    stagedBinding: &[u8],
) -> Result<quotaLedger, quotaRecoveryError> {
    let recovered = recoverQuotaLedger(
        committed,
        staged,
        trustedRevision,
        expectedEpoch,
        key,
        committedBinding,
        stagedBinding,
    )
    .map_err(|error| failure(quotaRecoveryPhase::validation, error))?;
    match committed.read(key, committedBinding) {
        Ok(current) if current == recovered => return Ok(recovered),
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(failure(quotaRecoveryPhase::validation, error)),
    }
    committed
        .replace(&recovered, key, committedBinding)
        .map_err(|error| failure(quotaRecoveryPhase::promotion, error))?;
    Ok(recovered)
}
