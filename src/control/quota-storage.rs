//! Encrypted quota evidence; the host owns authorization, revision trust and accounting continuity.
#![allow(non_snake_case, non_camel_case_types)]
use super::quotaRecord::quotaCheckpoint;
use std::{io, path::Path};

#[non_exhaustive]
pub struct quotaFile {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    native: crate::platform::policyFile::nativePolicyFile,
    #[cfg(windows)]
    native: crate::platform::windows::policyFile::nativePolicyFile,
}
/// Open an existing private directory and retain its exclusive writer lock. Use a separate
/// directory from flow policy files: both profiles retain the same policy/pending/lock names.
/// Native ownership, permission, filesystem and credential checks match openPolicyFile.
/// This creates no directory, stores no key and establishes no trusted revision authority.
pub fn openQuotaFile(directory: &Path) -> io::Result<quotaFile> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        return Ok(quotaFile {
            native: crate::platform::policyFile::nativePolicyFile::openQuota(directory)?,
        });
    }
    #[cfg(windows)]
    {
        return Ok(quotaFile {
            native: crate::platform::windows::policyFile::nativePolicyFile::openQuota(directory)?,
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
impl quotaFile {
    /// Authenticate encrypted evidence and require an exact independently trusted nonzero revision.
    /// The host serializes its revision authority through this read. Matching revision/file
    /// authentication does not establish continuity, measurement epoch, scope or counter monotonicity.
    /// Gap evidence remains a gap; reading never grants allowance or installs native quotas.
    pub fn read(
        &self,
        key: &[u8; 32],
        binding: &[u8],
        trustedRevision: u64,
    ) -> io::Result<quotaCheckpoint> {
        if trustedRevision == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "A nonzero trusted quota revision is required",
            ));
        }
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            let checkpoint = quotaCheckpoint::openSealed(&self.native.read()?, key, binding)?;
            if checkpoint.revision() != trustedRevision {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Quota checkpoint does not match the trusted revision",
                ));
            }
            Ok(checkpoint)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = (key, binding);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Private quota storage unavailable",
            ))
        }
    }
    /// Encrypt and replace evidence authorized by the host, without advancing any revision anchor.
    /// This does not compare prior counters or reject same-revision evidence. Host synchronization
    /// owns those rules. Native ambiguous-write details are policyWriteError; never infer rollback
    /// or blindly retry. Windows does not promise directory durability through power loss.
    pub fn replace(
        &mut self,
        checkpoint: &quotaCheckpoint,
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
