//! One-shot bookkeeping after trusted host authorization, not native authentication.
use super::{flowPolicyState, flowPolicyUpdate};
use std::{
    collections::BTreeMap,
    io,
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};

struct approvedAction {
    principal: Vec<u8>,
    update: Vec<u8>,
    revision: u64,
    expires: Instant,
}
struct approvalState {
    generation: u64,
    nextId: u64,
    pending: BTreeMap<u64, approvedAction>,
}
/// Private, non-secret process-local handle. It cannot be serialized or reconstructed by IPC.
/// Dropping a ticket leaves its bounded slot reserved until expiry or revokeAll.
pub struct policyTicket {
    authority: Weak<Mutex<approvalState>>,
    id: u64,
    generation: u64,
}
/// Host-owned approval scope. Create one per trusted authority/native enforcement scope.
/// Native caller identification, prompting and grants must happen before grant is called.
/// Every caller able to call grant is trusted; this is not a security boundary against that caller.
/// Restart loses all tickets. Native policy installation/persistence is the host's responsibility.
pub struct policyApproval {
    scope: Vec<u8>,
    state: Arc<Mutex<approvalState>>,
}
impl policyApproval {
    pub fn new(trustedScope: &[u8]) -> io::Result<Self> {
        if trustedScope.is_empty() || trustedScope.len() > 4096 {
            return Err(invalid());
        }
        Ok(Self {
            scope: trustedScope.to_vec(),
            state: Arc::new(Mutex::new(approvalState {
                generation: 1,
                nextId: 0,
                pending: BTreeMap::new(),
            })),
        })
    }
    /// Trusted native principal bytes must have a canonical, OS-specific encoding chosen by host.
    /// Grants bind to exact operation/arguments and current revision, for at most five minutes.
    /// There are at most64 live tickets. The scope and principal must never come from request claims.
    pub fn grant(
        &self,
        principal: &[u8],
        update: &flowPolicyUpdate,
        current: &flowPolicyState,
        lifetime: Duration,
    ) -> io::Result<policyTicket> {
        if principal.is_empty()
            || principal.len() > 1024
            || lifetime.is_zero()
            || lifetime > Duration::from_secs(300)
        {
            return Err(invalid());
        }
        let bytes = update.encode()?;
        if update.revision() < current.revision()
            || matches!(update, flowPolicyUpdate::publish { .. })
                && update.revision() == current.revision()
        {
            return Err(denied());
        }
        let now = Instant::now();
        let expires = now.checked_add(lifetime).ok_or_else(invalid)?;
        let mut state = self.state.lock().map_err(|_| denied())?;
        state.pending.retain(|_, action| action.expires > now);
        if state.pending.len() >= 64 {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Approval capacity reached",
            ));
        }
        let id = state.nextId.checked_add(1).ok_or_else(denied)?;
        state.nextId = id;
        state.pending.insert(
            id,
            approvedAction {
                principal: principal.to_vec(),
                update: bytes,
                revision: current.revision(),
                expires,
            },
        );
        Ok(policyTicket {
            authority: Arc::downgrade(&self.state),
            id,
            generation: state.generation,
        })
    }
    /// One attempt consumes the ticket, including expired, stale or mismatched attempts.
    /// The host supplies native caller identity and the same trusted scope chosen at construction.
    /// Mutex serializes ticket consumption; hold host synchronization through native installation.
    /// Success changes only the shared in-memory policy state, not native network settings.
    pub fn applyApproved(
        &self,
        ticket: &policyTicket,
        principal: &[u8],
        trustedScope: &[u8],
        update: flowPolicyUpdate,
        current: &mut flowPolicyState,
    ) -> io::Result<()> {
        current.apply(self.takeApproved(ticket, principal, trustedScope, update, current)?)
    }
    pub(crate) fn takeApproved(
        &self,
        ticket: &policyTicket,
        principal: &[u8],
        trustedScope: &[u8],
        update: flowPolicyUpdate,
        current: &flowPolicyState,
    ) -> io::Result<flowPolicyUpdate> {
        if !Weak::ptr_eq(&ticket.authority, &Arc::downgrade(&self.state)) {
            return Err(denied());
        }
        let mut state = self.state.lock().map_err(|_| denied())?;
        if ticket.generation != state.generation {
            return Err(denied());
        }
        let action = state.pending.remove(&ticket.id).ok_or_else(denied)?;
        if trustedScope != self.scope
            || principal != action.principal
            || Instant::now() >= action.expires
            || current.revision() != action.revision
            || update.encode()? != action.update
        {
            return Err(denied());
        }
        Ok(update)
    }
    /// Invalidate all outstanding approvals when host grants, native caller lifetime or scope
    /// authority changes. Policy state revocation alone does not revoke outstanding approvals.
    /// Generation exhaustion permanently disables grants.
    pub fn revokeAll(&self) -> io::Result<()> {
        let mut state = self.state.lock().map_err(|_| denied())?;
        state.pending.clear();
        match state.generation.checked_add(1) {
            Some(generation) => {
                state.generation = generation;
                Ok(())
            }
            None => {
                state.nextId = u64::MAX;
                Err(denied())
            }
        }
    }
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "Invalid approval bounds")
}
fn denied() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "Policy approval denied")
}
