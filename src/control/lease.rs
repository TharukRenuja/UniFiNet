//! Guarded transient reservation receiver. Durable authority remains host-owned.
#![allow(non_snake_case, non_camel_case_types)]
use super::{
    firewall::{createTransientBlocker, endpointBlock, endpointBlocker},
    quotaLedger::{quotaLease, quotaLedger},
};
use std::io;

pub struct reservedBlocker {
    native: endpointBlocker,
    epoch: [u8; 16],
    revision: u64,
    selectors: Vec<endpointBlock>,
    remaining: Vec<u64>,
    retired: bool,
}
/// Linux: create an owned transient scope that initially blocks every ledger selector.
/// Supply an independently authenticated current ledger, not an untrusted decoded proposal.
/// Native failure/process death releases rules (fail open); no elevation or persistence.
pub fn createReservedBlocker(ledger: &quotaLedger) -> io::Result<reservedBlocker> {
    if !cfg!(target_os = "linux") {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Guarded native reservation leases unavailable",
        ));
    }
    let selectors = ledger
        .rows()
        .iter()
        .map(|row| row.endpoint().clone())
        .collect::<Vec<_>>();
    let mut native = createTransientBlocker()?;
    native.replace(&selectors)?;
    Ok(reservedBlocker {
        native,
        epoch: ledger.epoch(),
        revision: ledger.revision(),
        selectors,
        remaining: ledger
            .rows()
            .iter()
            .map(|row| row.budgetBytes() - row.reservedBytes())
            .collect(),
        retired: true,
    })
}
impl reservedBlocker {
    /// Acknowledge retirement by blocking all selected endpoints before another reservation.
    /// Unused allowance is never returned to the ledger or this receiver.
    pub fn quiesce(&mut self) -> io::Result<()> {
        self.native.replace(&self.selectors)?;
        self.retired = true;
        Ok(())
    }
    /// Install only a newly committed lease after quiesce. Invalid input preserves current rules.
    /// Once native submission is attempted, revision and allowance stay spent even on error.
    /// This does not replace durable commit/CAS or make an old lease safe after restart.
    pub fn installLease(&mut self, lease: &quotaLease) -> io::Result<()> {
        if !self.retired
            || lease.epoch() != self.epoch
            || lease.revision() <= self.revision
            || lease.rows().len() != self.selectors.len()
            || lease
                .rows()
                .iter()
                .zip(self.selectors.iter().zip(&self.remaining))
                .any(|(row, (selector, remaining))| {
                    row.endpoint() != selector || row.allowanceBytes() > *remaining
                })
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Lease does not advance the pinned retired scope",
            ));
        }
        self.revision = lease.revision();
        for (remaining, row) in self.remaining.iter_mut().zip(lease.rows()) {
            *remaining -= row.allowanceBytes();
        }
        self.retired = false;
        self.native.replaceLease(lease)
    }
}
