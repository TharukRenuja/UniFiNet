//! Bounded encrypted checkpoints. The host owns key custody, revision trust and authorization.
#![allow(non_snake_case, non_camel_case_types)]
use super::flows::flowPolicyUpdate;
use std::{io, path::Path};

#[derive(Debug)]
pub struct policyWriteError {
    /// Replacement was attempted; successful publication may precede the error.
    pub replacementMayBeVisible: bool,
    pub nativeOsError: Option<i32>,
    /// Cleanup of a pending file created by this call failed.
    pub temporaryMayRemain: bool,
}
impl std::fmt::Display for policyWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Policy checkpoint write failed; inspect visibility before retrying")
    }
}
impl std::error::Error for policyWriteError {}

#[non_exhaustive]
pub struct policyFile {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    native: crate::platform::policyFile::nativePolicyFile,
}
/// Open an existing owner-only absolute directory and retain its exclusive advisory writer lock.
/// Same-principal or privileged attackers can bypass advisory locks. Host controls the
/// directory tree and credential lifetime. Filesystem/device sync guarantees still apply.
/// No directory creation, key storage, revision comparison or native policy installation.
pub fn openPolicyFile(directory: &Path) -> io::Result<policyFile> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        return Ok(policyFile {
            native: crate::platform::policyFile::nativePolicyFile::open(directory)?,
        });
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = directory;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Private policy storage unavailable",
        ))
    }
}
impl policyFile {
    pub fn read(&self, key: &[u8; 32], binding: &[u8]) -> io::Result<flowPolicyUpdate> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            flowPolicyUpdate::openSealed(&self.native.read()?, key, binding)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (key, binding);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Private policy storage unavailable",
            ))
        }
    }
    /// Sync ciphertext, atomically replace its name, then sync the directory. A write error
    /// can report an already visible replacement; never blindly retry or infer rollback.
    /// A leftover pending file blocks writes until the host explicitly reconciles it.
    pub fn replace(
        &mut self,
        update: &flowPolicyUpdate,
        key: &[u8; 32],
        binding: &[u8],
    ) -> io::Result<()> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            self.native.replace(&update.seal(key, binding)?)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (update, key, binding);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Private policy storage unavailable",
            ))
        }
    }
}
