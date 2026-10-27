//! Atomic outbound quotas in complete raw IP packet bytes; no packet data is retained.
#![allow(non_snake_case, non_camel_case_types)]
use super::{
    firewall::{endpointQuota, quotaUsage, validateEndpointQuotas},
    flows::flowDirection,
};
use crate::{
    observe::packet::{decodeIpSnapshot, decodePacket, packetFormat},
    system::socketProtocol,
};
use std::{
    io,
    sync::{Mutex, MutexGuard},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum packetQuotaDecision {
    allow,
    drop,
}

struct quotaState {
    revision: u64,
    epoch: Option<[u8; 16]>,
    leaseLimits: Option<Vec<(super::firewall::endpointBlock, u64)>>,
    active: bool,
    rows: Vec<quotaUsage>,
}

/// A process-local budget authority shared by concurrent native callbacks.
/// Recreating this object loses revision history; the host must authenticate publication and
/// prevent restart from replaying old allowance. No persistence or native enforcement is supplied.
pub struct packetQuotaState {
    state: Mutex<quotaState>,
}
impl Default for packetQuotaState {
    fn default() -> Self {
        Self::new()
    }
}
impl packetQuotaState {
    /// Starts inactive: every packet is dropped until an explicit publication succeeds.
    pub fn new() -> Self {
        Self {
            state: Mutex::new(quotaState {
                revision: 0,
                epoch: None,
                leaseLimits: None,
                active: false,
                rows: Vec::new(),
            }),
        }
    }
    /// Inactive reservation receiver pinned to independently trusted epoch/revision authority.
    /// Recovery burns old leases; only a newly committed strictly newer lease may activate it.
    pub fn forLedger(epoch: [u8; 16], revisionFloor: u64) -> io::Result<Self> {
        if epoch == [0; 16] || revisionFloor == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Ledger epoch and revision floor must be nonzero",
            ));
        }
        Ok(Self {
            state: Mutex::new(quotaState {
                revision: revisionFloor,
                epoch: Some(epoch),
                leaseLimits: None,
                active: false,
                rows: Vec::new(),
            }),
        })
    }
    /// Pin selectors and the unreserved remainder of an independently trusted ledger.
    /// This stronger receiver requires stop/revoke before every replacement and never refunds.
    pub fn fromLedger(ledger: &super::quotaLedger::quotaLedger) -> io::Result<Self> {
        let mut receiver = Self::forLedger(ledger.epoch(), ledger.revision())?;
        receiver
            .state
            .get_mut()
            .expect("new unpoisoned receiver")
            .leaseLimits = Some(
            ledger
                .rows()
                .iter()
                .map(|row| {
                    (
                        row.endpoint().clone(),
                        row.budgetBytes() - row.reservedBytes(),
                    )
                })
                .collect(),
        );
        Ok(receiver)
    }
    /// Install the complete newly committed lease, including selected zero allowances.
    /// Host must quiesce the previous native scope first. This is not durable replay protection.
    pub fn publishLease(&self, lease: &super::quotaLedger::quotaLease) -> io::Result<()> {
        let mut state = self.lock()?;
        if state.epoch != Some(lease.epoch()) || lease.revision() <= state.revision {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Lease does not match pinned authority or advance its revision",
            ));
        }
        if let Some(limits) = &state.leaseLimits {
            if state.active
                || limits.len() != lease.rows().len()
                || limits
                    .iter()
                    .zip(lease.rows())
                    .any(|((endpoint, remaining), row)| {
                        endpoint != row.endpoint() || row.allowanceBytes() > *remaining
                    })
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Lease exceeds the pinned retired ledger scope",
                ));
            }
        }
        if let Some(limits) = &mut state.leaseLimits {
            for ((_, remaining), row) in limits.iter_mut().zip(lease.rows()) {
                *remaining -= row.allowanceBytes();
            }
        }
        state.rows = lease
            .rows()
            .iter()
            .map(|row| quotaUsage {
                endpoint: row.endpoint().clone(),
                budgetBytes: row.allowanceBytes(),
                usedBytes: 0,
            })
            .collect();
        state.revision = lease.revision();
        state.active = true;
        Ok(())
    }
    fn lock(&self) -> io::Result<MutexGuard<'_, quotaState>> {
        self.state
            .lock()
            .map_err(|_| io::Error::other("Packet quota state is poisoned"))
    }
    /// Publishes fresh budgets only at a strictly newer nonzero revision.
    /// Invalid or repeated publication leaves the current budgets and activity unchanged.
    pub fn publish(&self, revision: u64, rules: &[endpointQuota]) -> io::Result<()> {
        validateEndpointQuotas(rules)?;
        let mut state = self.lock()?;
        if state.epoch.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Ledger receivers require newly committed leases",
            ));
        }
        if revision == 0 || revision <= state.revision {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Quota revision must strictly increase",
            ));
        }
        state.rows = rules
            .iter()
            .map(|rule| quotaUsage {
                endpoint: rule.endpoint.clone(),
                budgetBytes: rule.budgetBytes,
                usedBytes: 0,
            })
            .collect();
        state.revision = revision;
        state.active = true;
        Ok(())
    }
    /// Invalidates allowance while retaining its revision. A newer publication is required.
    /// The native host must exclude callbacks from a retired provider before starting another.
    pub fn stop(&self) -> io::Result<()> {
        let mut state = self.lock()?;
        state.active = false;
        state.rows.clear();
        Ok(())
    }
    /// Revokes at a nonzero same-or-newer revision, retaining the revision barrier.
    pub fn revoke(&self, revision: u64) -> io::Result<()> {
        let mut state = self.lock()?;
        if revision == 0 || revision < state.revision {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Quota revocation is stale",
            ));
        }
        state.revision = revision;
        state.active = false;
        state.rows.clear();
        Ok(())
    }
    pub fn revision(&self) -> io::Result<u64> {
        Ok(self.lock()?.revision)
    }
    pub fn isActive(&self) -> bool {
        self.lock().map(|state| state.active).unwrap_or(false)
    }
    /// Snapshots reserved packet bytes, not successful delivery, payload or link-layer bytes.
    /// Lease receivers retain zero-budget selectors; these are not ordinary quotaCheckpoint rows.
    pub fn usage(&self) -> io::Result<Vec<quotaUsage>> {
        let state = self.lock()?;
        if !state.active {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "Packet quotas are inactive",
            ));
        }
        Ok(state.rows.clone())
    }
    /// Atomically reserves the whole raw IP packet or drops it without consuming allowance.
    /// Inbound and unselected valid unfragmented packets pass without debit. Unknown direction,
    /// malformed/unsupported parsing, fragments, trailing bytes and inactive/poisoned state drop.
    /// Parsed matching-family ICMP passes without debit; other protocols drop. Checksums are not validated.
    pub fn decide(&self, direction: Option<flowDirection>, bytes: &[u8]) -> packetQuotaDecision {
        let Ok(mut state) = self.lock() else {
            return packetQuotaDecision::drop;
        };
        if !state.active || direction.is_none() {
            return packetQuotaDecision::drop;
        }
        let declaredLength = match bytes.first().map(|byte| byte >> 4) {
            Some(4) if bytes.len() >= 20 => usize::from(u16::from_be_bytes([bytes[2], bytes[3]])),
            Some(6) if bytes.len() >= 40 => {
                40 + usize::from(u16::from_be_bytes([bytes[4], bytes[5]]))
            }
            _ => return packetQuotaDecision::drop,
        };
        if declaredLength != bytes.len() {
            return packetQuotaDecision::drop;
        }
        let Ok(packet) = decodePacket(packetFormat::rawIp, bytes) else {
            return packetQuotaDecision::drop;
        };
        if packet.fragmented {
            return packetQuotaDecision::drop;
        }
        // The strict capture decoder permits UDP zero/inconsistent lengths; the snapshot validator rejects them.
        if packet.ipProtocol == 17 && decodeIpSnapshot(bytes).is_err() {
            return packetQuotaDecision::drop;
        }
        let protocol = match packet.ipProtocol {
            6 => socketProtocol::tcp,
            17 => socketProtocol::udp,
            1 if packet.destinationAddress.is_ipv4() => return packetQuotaDecision::allow,
            58 if packet.destinationAddress.is_ipv6() => return packetQuotaDecision::allow,
            _ => return packetQuotaDecision::drop,
        };
        let Some(port) = packet.destinationPort else {
            return packetQuotaDecision::drop;
        };
        if direction == Some(flowDirection::inbound) {
            return packetQuotaDecision::allow;
        }
        let Some(row) = state.rows.iter_mut().find(|row| {
            row.endpoint.address == packet.destinationAddress
                && row.endpoint.port == port
                && row.endpoint.protocol == protocol
        }) else {
            return packetQuotaDecision::allow;
        };
        let packetBytes = bytes.len() as u64;
        if packetBytes > row.budgetBytes - row.usedBytes {
            return packetQuotaDecision::drop;
        }
        row.usedBytes += packetBytes;
        packetQuotaDecision::allow
    }
}
