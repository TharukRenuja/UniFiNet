//! Restart-safe revision custody; deployment must establish independent authority ownership.
#![allow(non_snake_case, non_camel_case_types)]
use super::envelope;
use std::{io, path::Path};

#[non_exhaustive]
pub struct revisionFile {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    native: crate::platform::policyFile::nativePolicyFile,
    #[cfg(windows)]
    native: crate::platform::windows::policyFile::nativePolicyFile,
}
/// Retain an exclusive cooperating-writer lock in an existing private directory.
/// Use a separate directory from other storage profiles (same policy/pending/lock names).
/// Host authenticates requests and owns keys, epoch, scope binding and directory hierarchy.
/// Restoring this file together with policy defeats rollback detection. Same-principal and
/// privileged replacement are outside this boundary; independence requires deployment controls.
/// Native ownership checks and platform durability limits match openPolicyFile.
pub fn openRevisionFile(directory: &Path) -> io::Result<revisionFile> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        return Ok(revisionFile {
            native: crate::platform::policyFile::nativePolicyFile::openRevision(directory)?,
        });
    }
    #[cfg(windows)]
    {
        return Ok(revisionFile {
            native: crate::platform::windows::policyFile::nativePolicyFile::openRevision(
                directory,
            )?,
        });
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = directory;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Revision storage unavailable",
        ))
    }
}
fn validate(epoch: &[u8; 16], binding: &[u8]) -> io::Result<()> {
    envelope::validateBinding(binding)?;
    if *epoch == [0; 16] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Deployment epoch must be nonzero",
        ));
    }
    Ok(())
}
impl revisionFile {
    /// Explicit first provisioning only; never call automatically after a missing-record read.
    /// A write error can leave a visible record. Inspect/reconcile instead of blindly retrying.
    pub fn initialize(
        &mut self,
        epoch: &[u8; 16],
        key: &[u8; 32],
        binding: &[u8],
    ) -> io::Result<()> {
        validate(epoch, binding)?;
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            match self.native.read() {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    self.write(epoch, 0, key, binding)
                }
                Err(error) => Err(error),
                Ok(_) => Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "Revision record already exists",
                )),
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = key;
            Err(io::ErrorKind::Unsupported.into())
        }
    }
    /// Authenticate and require the independently supplied deployment epoch and scope binding.
    /// Missing, damaged or wrong-epoch records are errors, never revision zero.
    pub fn read(&self, epoch: &[u8; 16], key: &[u8; 32], binding: &[u8]) -> io::Result<u64> {
        validate(epoch, binding)?;
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            let record = envelope::open(
                &self.native.read()?,
                key,
                binding,
                b"UNFR",
                b"unifinet.revision.v1\0",
                24..=24,
            )?;
            if &record[..16] != epoch {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Deployment epoch mismatch",
                ));
            }
            Ok(u64::from_be_bytes(record[16..24].try_into().unwrap()))
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = key;
            Err(io::ErrorKind::Unsupported.into())
        }
    }
    /// Advance strictly while retaining this writer lock. On error reread before reconciliation:
    /// native replacement may already be visible. Never lower or recreate the authority.
    pub fn advance(
        &mut self,
        expected: u64,
        next: u64,
        epoch: &[u8; 16],
        key: &[u8; 32],
        binding: &[u8],
    ) -> io::Result<()> {
        if next <= expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Revision must strictly increase",
            ));
        }
        if self.read(epoch, key, binding)? != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Revision comparison failed",
            ));
        }
        self.write(epoch, next, key, binding)
    }
    fn write(
        &mut self,
        epoch: &[u8; 16],
        revision: u64,
        key: &[u8; 32],
        binding: &[u8],
    ) -> io::Result<()> {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            let mut record = zeroize::Zeroizing::new([0u8; 24]);
            record[..16].copy_from_slice(epoch);
            record[16..].copy_from_slice(&revision.to_be_bytes());
            self.native.replace(&envelope::seal(
                &record[..],
                key,
                binding,
                b"UNFR",
                b"unifinet.revision.v1\0",
                24..=24,
            )?)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = (epoch, revision, key, binding);
            Err(io::ErrorKind::Unsupported.into())
        }
    }
}
