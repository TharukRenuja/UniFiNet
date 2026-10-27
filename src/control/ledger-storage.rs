//! Encrypted reservation ledgers; hosts own independent revision and epoch authority.
#![allow(non_snake_case, non_camel_case_types)]
use super::quotaLedger::quotaLedger;
use std::{io, path::Path};

#[non_exhaustive]
pub struct ledgerFile {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    native: crate::platform::policyFile::nativePolicyFile,
    #[cfg(windows)]
    native: crate::platform::windows::policyFile::nativePolicyFile,
}
/// Open an existing private directory and retain its exclusive writer lock. Use a separate
/// directory from flow policy and quota evidence files: both profiles retain the same policy/pending/lock names.
/// Native ownership, permission, filesystem and credential checks match openPolicyFile.
/// This creates no directory, stores no key and establishes no trusted revision authority.
pub fn openLedgerFile(directory: &Path) -> io::Result<ledgerFile> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        return Ok(ledgerFile {
            native: crate::platform::policyFile::nativePolicyFile::openLedger(directory)?,
        });
    }
    #[cfg(windows)]
    {
        return Ok(ledgerFile {
            native: crate::platform::windows::policyFile::nativePolicyFile::openLedger(directory)?,
        });
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = directory;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Private quota storage unavailable",
        ))
    }
}
impl ledgerFile {
    /// Authenticate a bounded ledger without selecting trusted revision or accounting epoch.
    /// Reading never restores previously granted leases or creates allowance.
    pub fn read(&self, key: &[u8; 32], binding: &[u8]) -> io::Result<quotaLedger> {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            quotaLedger::openSealed(&self.native.read()?, key, binding)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = (key, binding);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Private quota ledger storage unavailable",
            ))
        }
    }
    /// Encrypt and replace evidence authorized by the host, without advancing any revision anchor.
    /// This does not compare prior counters or reject same-revision evidence. Host synchronization
    /// owns those rules. Native ambiguous-write details are policyWriteError; never infer rollback
    /// or blindly retry. Windows does not promise directory durability through power loss.
    pub fn replace(
        &mut self,
        checkpoint: &quotaLedger,
        key: &[u8; 32],
        binding: &[u8],
    ) -> io::Result<()> {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            self.native.replace(&checkpoint.seal(key, binding)?)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = (checkpoint, key, binding);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Private quota storage unavailable",
            ))
        }
    }
}
