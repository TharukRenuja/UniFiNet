//! Connection-scoped request admission after native transport authentication.
use super::{flowPolicyState, flowPolicyUpdate, policyApproval, policyTicket};
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

/// Bounded request bytes are unauthenticated and sensitive; use an authenticated transport.
/// The session ID is server-issued, never chosen or trusted from a client's identity claims.
pub struct policyRequest {
    sessionId: [u8; 32],
    requestId: u64,
    update: flowPolicyUpdate,
    admitted: bool,
}
impl policyRequest {
    pub fn new(sessionId: [u8; 32], requestId: u64, update: flowPolicyUpdate) -> io::Result<Self> {
        if sessionId == [0; 32] || requestId == 0 {
            return Err(invalid());
        }
        update.encode()?;
        Ok(Self {
            sessionId,
            requestId,
            update,
            admitted: false,
        })
    }
    pub fn requestId(&self) -> u64 {
        self.requestId
    }
    pub fn update(&self) -> &flowPolicyUpdate {
        &self.update
    }
    /// UNFQ v1:48-byte header followed by an exact existing UNFU update;64..5696 bytes.
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::with_capacity(48 + 5648);
        bytes.extend_from_slice(b"UNFQ\x01\0\0\0");
        bytes.extend_from_slice(&self.sessionId);
        bytes.extend_from_slice(&self.requestId.to_be_bytes());
        bytes.extend_from_slice(&self.update.encode()?);
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if !(64..=5696).contains(&bytes.len()) || &bytes[..4] != b"UNFQ" || bytes[5..8] != [0; 3] {
            return Err(invalid());
        }
        if bytes[4] != 1 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Unsupported policy request version",
            ));
        }
        Self::new(
            bytes[8..40].try_into().unwrap(),
            u64::from_be_bytes(bytes[40..48].try_into().unwrap()),
            flowPolicyUpdate::decode(&bytes[48..])?,
        )
    }
}

/// Cloneable revoke-only connection handle for trusted grant/disconnect watchers.
/// Revocation is permanent and checked at admission, approval and application checkpoints.
/// It does not interrupt a native prompt, close transport, erase tickets immediately or
/// roll back an operation already past its final check. Host serialization remains required.
#[derive(Clone)]
pub struct policyRequestRevocation {
    closed: Arc<AtomicBool>,
}
impl policyRequestRevocation {
    pub fn revoke(&self) {
        self.closed.store(true, Ordering::Release);
    }
}

/// Host-owned, sequential gate for ONE already authenticated connection and authority scope.
/// Host must generate a fresh unpredictable32-byte session ID for every connection/restart,
/// authenticate server identity before sending that ID, and authenticate the native client.
/// Reused IDs defeat cross-connection replay isolation. No cryptography, I/O or durable replay
/// watermark is supplied. Host callers of approve are trusted and must obtain fresh native
/// per-action authorization. Never build nativePrincipal/trustedScope from request claims.
/// Bind this gate exclusively to its authenticated transport; close both on protocol failure.
pub struct policyRequestSession {
    sessionId: [u8; 32],
    principal: Vec<u8>,
    scope: Vec<u8>,
    lastId: u64,
    closed: Arc<AtomicBool>,
    pending: bool,
    approval: policyApproval,
}
impl policyRequestSession {
    /// Generate a fresh OS-random challenge for one already authenticated connection.
    /// Send the returned ID only through that connection after server authentication.
    /// Entropy failure is an error; never fall back to time, process IDs or fixed challenges.
    #[cfg(feature = "policySeal")]
    pub fn newRandom(nativePrincipal: &[u8], trustedScope: &[u8]) -> io::Result<(Self, [u8; 32])> {
        use aes_gcm::aead::Generate;
        let sessionId = <[u8; 32]>::try_generate().map_err(io::Error::other)?;
        Ok((
            Self::new(sessionId, nativePrincipal, trustedScope)?,
            sessionId,
        ))
    }
    pub fn new(
        sessionId: [u8; 32],
        nativePrincipal: &[u8],
        trustedScope: &[u8],
    ) -> io::Result<Self> {
        if sessionId == [0; 32] || nativePrincipal.is_empty() || nativePrincipal.len() > 982 {
            return Err(invalid());
        }
        let approval = policyApproval::new(trustedScope)?;
        Ok(Self {
            sessionId,
            principal: nativePrincipal.to_vec(),
            scope: trustedScope.to_vec(),
            lastId: 0,
            closed: Arc::new(AtomicBool::new(false)),
            pending: false,
            approval,
        })
    }
    /// The handle can invalidate this connection from another task, but cannot approve/reopen it.
    pub fn revocationHandle(&self) -> policyRequestRevocation {
        policyRequestRevocation {
            closed: Arc::clone(&self.closed),
        }
    }
    /// Strictly increasing IDs; one outstanding request. Admission invalidates prior tickets.
    /// Malformed, replayed or wrong-session input permanently closes this gate and revokes tickets.
    pub fn admit(&mut self, bytes: &[u8]) -> io::Result<policyRequest> {
        if self.closed.load(Ordering::Acquire) {
            return Err(denied());
        }
        let mut request = match policyRequest::decode(bytes) {
            Ok(request)
                if request.sessionId == self.sessionId && request.requestId > self.lastId =>
            {
                request
            }
            _ => {
                self.revoke()?;
                return Err(denied());
            }
        };
        self.approval.revokeAll()?;
        self.lastId = request.requestId;
        self.pending = true;
        request.admitted = true;
        Ok(request)
    }
    pub(crate) fn check(&self, request: &policyRequest, nativePrincipal: &[u8]) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire)
            || !self.pending
            || !request.admitted
            || request.sessionId != self.sessionId
            || request.requestId != self.lastId
            || nativePrincipal != self.principal
        {
            return Err(denied());
        }
        Ok(())
    }
    fn binding(&self, request: &policyRequest) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(42 + self.principal.len());
        bytes.extend_from_slice(&(self.principal.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&self.principal);
        bytes.extend_from_slice(&self.sessionId);
        bytes.extend_from_slice(&request.requestId.to_be_bytes());
        bytes
    }
    /// Call only AFTER trusted native authorization of this exact request's update.
    /// Recheck native peer/grant freshness before calling, including after an interactive prompt.
    pub fn approve(
        &self,
        request: &policyRequest,
        nativePrincipal: &[u8],
        current: &flowPolicyState,
        lifetime: Duration,
    ) -> io::Result<policyTicket> {
        self.check(request, nativePrincipal)?;
        self.approval
            .grant(&self.binding(request), &request.update, current, lifetime)
    }
    /// One-shot exact-request approval; changes shared memory only, never native enforcement.
    /// Host must serialize revision/grant checks through native installation and persistence.
    pub fn applyApproved(
        &mut self,
        request: policyRequest,
        ticket: &policyTicket,
        nativePrincipal: &[u8],
        current: &mut flowPolicyState,
    ) -> io::Result<()> {
        current.apply(self.takeApproved(request, ticket, nativePrincipal, current)?)
    }
    pub(crate) fn takeApproved(
        &mut self,
        request: policyRequest,
        ticket: &policyTicket,
        nativePrincipal: &[u8],
        current: &flowPolicyState,
    ) -> io::Result<flowPolicyUpdate> {
        if self.check(&request, nativePrincipal).is_err() {
            self.revoke()?;
            return Err(denied());
        }
        self.pending = false;
        self.approval.takeApproved(
            ticket,
            &self.binding(&request),
            &self.scope,
            request.update,
            current,
        )
    }
    /// Permanently closes admission and revokes every ticket on disconnect or grant change.
    pub fn revoke(&mut self) -> io::Result<()> {
        self.closed.store(true, Ordering::Release);
        self.pending = false;
        self.approval.revokeAll()
    }
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid bounded policy request")
}
fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Policy request session denied",
    )
}
