//! Explicit WinDivert packet quota worker; no driver installation or background pump.
#![allow(non_snake_case, non_camel_case_types)]
use super::{
    firewall::{endpointQuota, quotaUsage},
    packetQuota::packetQuotaState,
    quotaLedger::{quotaLease, quotaLedger},
};
use std::{io, path::Path, time::Duration};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum packetDropCause {
    policy,
    nativeMetadata,
    receiveDeadline,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum packetStep {
    idle,
    reinjected {
        packetBytes: u32,
    },
    dropped {
        packetBytes: u32,
        cause: packetDropCause,
    },
}
#[non_exhaustive]
pub struct windowsPacketQuota {
    #[cfg(windows)]
    native: crate::platform::windows::divert::quotaSession,
}
/// Explicitly capture all outbound NETWORK traffic with an already installed WinDivert2 driver.
/// Requires a trusted matching DLL and authorized non-impersonated caller. Host must continuously
/// pump processNext on a worker; queue overflow, failures or close may drop packets/fail open.
/// Includes loopback, so a stalled worker/debugger can stall its own control traffic. No PID scope.
pub fn openWindowsPacketQuota(
    trustedDll: &Path,
    revision: u64,
    rules: &[endpointQuota],
) -> io::Result<windowsPacketQuota> {
    let state = packetQuotaState::new();
    state.publish(revision, rules)?;
    open(trustedDll, state)
}
/// Initially deny through a trusted ledger-pinned receiver. Retire before every fresh lease.
/// Durable authority, native outage behavior and host pump supervision remain caller-owned.
pub fn openWindowsLedgerQuota(
    trustedDll: &Path,
    ledger: &quotaLedger,
) -> io::Result<windowsPacketQuota> {
    open(trustedDll, packetQuotaState::fromLedger(ledger)?)
}
fn open(path: &Path, state: packetQuotaState) -> io::Result<windowsPacketQuota> {
    #[cfg(windows)]
    {
        Ok(windowsPacketQuota {
            native: crate::platform::windows::divert::quotaSession::open(path, state)?,
        })
    }
    #[cfg(not(windows))]
    {
        let _ = (path, state);
        Err(unsupported())
    }
}
#[cfg(not(windows))]
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "Windows packet quota worker unavailable",
    )
}
impl windowsPacketQuota {
    /// One receive/decision/reinjection step; wait is positive and <=60s, rounded up to ms.
    /// Cancellation drain and synchronous native send can exceed the wait. Reinjection ack is
    /// not delivery. Send failure may follow a native effect; never retry/refund automatically.
    pub fn processNext(&mut self, receiveWait: Duration) -> io::Result<packetStep> {
        let millis = crate::diagnostics::driver::cancellationWait(receiveWait)?;
        #[cfg(windows)]
        {
            self.native.process(millis)
        }
        #[cfg(not(windows))]
        {
            let _ = millis;
            Err(unsupported())
        }
    }
    pub fn publish(&mut self, revision: u64, rules: &[endpointQuota]) -> io::Result<()> {
        #[cfg(windows)]
        {
            self.native.requireOpen()?;
            self.native.state.publish(revision, rules)
        }
        #[cfg(not(windows))]
        {
            let _ = (revision, rules);
            Err(unsupported())
        }
    }
    pub fn installLease(&mut self, lease: &quotaLease) -> io::Result<()> {
        #[cfg(windows)]
        {
            self.native.requireOpen()?;
            self.native.state.publishLease(lease)
        }
        #[cfg(not(windows))]
        {
            let _ = lease;
            Err(unsupported())
        }
    }
    /// Retire allowance without advancing its revision or closing native capture.
    /// Continue pumping: all captured traffic drops until a fresh publication/lease succeeds.
    /// Read usage first. Already queued native packets are not flushed or generation-tagged.
    pub fn quiesce(&mut self) -> io::Result<()> {
        #[cfg(windows)]
        {
            self.native.requireOpen()?;
            self.native.state.stop()
        }
        #[cfg(not(windows))]
        {
            Err(unsupported())
        }
    }
    /// Deny while processing continues; preserves lease revision/depletion barriers.
    pub fn revoke(&mut self, revision: u64) -> io::Result<()> {
        #[cfg(windows)]
        {
            self.native.requireOpen()?;
            self.native.state.revoke(revision)
        }
        #[cfg(not(windows))]
        {
            let _ = revision;
            Err(unsupported())
        }
    }
    /// Consume the worker and acknowledge native scope closure. Read usage before closing.
    /// Drop is best-effort; use this result before handing scope ownership to a replacement.
    /// Failure leaves native closure uncertain: do not infer safe replacement or retry a grant.
    pub fn close(mut self) -> io::Result<()> {
        #[cfg(windows)]
        {
            self.native.close()
        }
        #[cfg(not(windows))]
        {
            let _ = &mut self;
            Err(unsupported())
        }
    }
    /// Reserved raw-IP packet bytes, including failed sends. Not wire/delivery billing.
    pub fn usage(&self) -> io::Result<Vec<quotaUsage>> {
        #[cfg(windows)]
        {
            self.native.requireOpen()?;
            self.native.state.usage()
        }
        #[cfg(not(windows))]
        {
            Err(unsupported())
        }
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn invalidPolicyNeverOpensDriver() {
        assert!(openWindowsPacketQuota(Path::new("untrusted"), 0, &[]).is_err());
        #[cfg(not(windows))]
        assert_eq!(
            openWindowsPacketQuota(Path::new("untrusted"), 1, &[])
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::Unsupported
        );
    }
}
