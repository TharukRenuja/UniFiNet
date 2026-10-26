//! Bounded encrypted checkpoints. The host owns key custody, revision trust and authorization.
#![allow(non_snake_case, non_camel_case_types)]
use super::flows::{flowPolicyState, flowPolicyUpdate};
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
    #[cfg(windows)]
    native: crate::platform::windows::policyFile::nativePolicyFile,
}
/// Open an existing owner-only absolute directory and retain its exclusive writer lock.
/// POSIX uses advisory locking; Windows uses exclusive file sharing. Host controls the
/// directory tree and credential lifetime. Same-principal/privileged attacks remain outside
/// this boundary. Windows requires a local drive path without reparse components and a
/// protected DACL allowing only the current effective user SID. Filesystem guarantees apply.
/// No directory creation, key storage, revision comparison or native policy installation.
pub fn openPolicyFile(directory: &Path) -> io::Result<policyFile> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        return Ok(policyFile {
            native: crate::platform::policyFile::nativePolicyFile::open(directory)?,
        });
    }
    #[cfg(windows)]
    {
        return Ok(policyFile {
            native: crate::platform::windows::policyFile::nativePolicyFile::open(directory)?,
        });
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = directory;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Private policy storage unavailable",
        ))
    }
}
impl policyFile {
    /// Apply an update only against the host's independently trusted current revision.
    /// Revision0 permits bootstrap only when the policy file is absent. A retained writer
    /// lock serializes cooperating writers; it does not protect a compromised principal.
    /// Returns state only after replacement succeeds. Host still coordinates its independent
    /// anchor and native enforcement; ambiguous write errors require explicit reconciliation.
    pub fn apply(
        &mut self,
        update: flowPolicyUpdate,
        trustedRevision: u64,
        key: &[u8; 32],
        binding: &[u8],
    ) -> io::Result<flowPolicyState> {
        let mut state = match self.read(key, binding) {
            Ok(checkpoint) => flowPolicyState::recover(checkpoint, trustedRevision)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound && trustedRevision == 0 => {
                flowPolicyState::default()
            }
            Err(error) => return Err(error),
        };
        state.apply(update)?;
        let checkpoint = state.checkpoint().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Policy update produced no checkpoint",
            )
        })?;
        self.replace(&checkpoint, key, binding)?;
        Ok(state)
    }
    pub fn read(&self, key: &[u8; 32], binding: &[u8]) -> io::Result<flowPolicyUpdate> {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            flowPolicyUpdate::openSealed(&self.native.read()?, key, binding)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = (key, binding);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Private policy storage unavailable",
            ))
        }
    }
    /// Sync ciphertext and replace its name. POSIX then syncs the directory; Windows flushes
    /// the renamed write-through file without promising directory/power-loss durability. A write error
    /// can report an already visible replacement; never blindly retry or infer rollback.
    /// A leftover pending file blocks writes until the host explicitly reconciles it.
    pub fn replace(
        &mut self,
        update: &flowPolicyUpdate,
        key: &[u8; 32],
        binding: &[u8],
    ) -> io::Result<()> {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            self.native.replace(&update.seal(key, binding)?)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = (update, key, binding);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Private policy storage unavailable",
            ))
        }
    }
}
