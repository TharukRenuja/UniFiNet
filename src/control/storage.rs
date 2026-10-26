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
