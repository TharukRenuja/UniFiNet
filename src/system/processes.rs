//! Read-only process lifetime handles. A PID alone is not stable ownership evidence.
#![allow(non_snake_case, non_camel_case_types)]
use std::io;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct processStart {
    pub value: u64,
    pub unitsPerSecond: u64,
    pub basis: &'static str,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct processIdentity {
    pub processId: u32,
    pub start: processStart,
}
/// Native executable-path snapshot, not an immutable image or trusted application identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct processImage {
    pub identity: processIdentity,
    pub path: std::path::PathBuf,
    pub provider: &'static str,
}
/// Retained sampled executable file; not signer trust or a continuous exec generation.
/// Linux currently supports this reference. It grants no file-content or mutation access.
pub struct processImageReference {
    identity: processIdentity,
    #[cfg(target_os = "linux")]
    native: std::fs::File,
}
impl processImageReference {
    pub fn identity(&self) -> &processIdentity {
        &self.identity
    }
    /// Compares retained native file objects, independent of pathname. The same file can
    /// be executed repeatedly; equality does not prove unchanged execution or file contents.
    pub fn refersToSameFile(&self, other: &Self) -> io::Result<bool> {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            let left = self.native.metadata()?;
            let right = other.native.metadata()?;
            Ok(left.dev() == right.dev() && left.ino() == right.ino())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = other;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Retained executable file comparison unavailable",
            ))
        }
    }
}
/// Retains a native lifetime handle/exit monitor; copying identity data does not retain it.
pub struct processHandle {
    identity: processIdentity,
    #[cfg(target_os = "linux")]
    native: crate::platform::linux::pinnedProcess,
    #[cfg(target_os = "windows")]
    native: crate::platform::windows::pinnedProcess,
    #[cfg(target_os = "macos")]
    native: crate::platform::macos::pinnedProcess,
}
impl processHandle {
    #[cfg(all(target_os = "linux", feature = "trafficObserve"))]
    pub(crate) fn executionDescriptor(&self) -> std::os::fd::BorrowedFd<'_> {
        self.native.executionDescriptor()
    }
    /// Samples and retains the current executable file without reopening its display path.
    /// Linux compares a second executable sample and returns `Interrupted` when they differ.
    /// Exec after that comparison or exec away-and-back can escape detection; this does not
    /// establish script identity, code integrity or trust. Native errors remain explicit.
    pub fn pinImage(&self) -> io::Result<processImageReference> {
        #[cfg(target_os = "linux")]
        {
            Ok(processImageReference {
                identity: self.identity.clone(),
                native: self.native.pinImage(&self.identity)?,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Retained executable file backend unavailable",
            ))
        }
    }
    /// Reads native executable location with lifetime checks. Exec/rename/deletion can change it
    /// without changing process start identity. No canonicalization, file opening, hashing or execution
    /// of the returned path is performed; permissions and native availability errors remain explicit.
    pub fn image(&self) -> io::Result<processImage> {
        if !self.isRunning()? {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Process has exited",
            ));
        }
        #[cfg(target_os = "linux")]
        {
            self.native.image(&self.identity)
        }
        #[cfg(target_os = "windows")]
        {
            self.native.image(&self.identity)
        }
        #[cfg(target_os = "macos")]
        {
            self.native.image(&self.identity)
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Process image backend unavailable",
            ))
        }
    }
    pub fn identity(&self) -> &processIdentity {
        &self.identity
    }
    /// Checks the retained object/exit monitor, never reopens its numeric PID.
    pub fn isRunning(&self) -> io::Result<bool> {
        #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
        {
            self.native.isRunning()
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Process lifetime backend is unavailable for this OS",
        ))
    }
}
/// Opens the currently live process with this PID without requesting mutation rights.
/// Does not prove association with a previously observed socket row or network operation.
/// Native start bases differ; do not compare them or expand coarse ticks into exact ns IDs.
pub fn openProcess(processId: u32) -> io::Result<processHandle> {
    if processId == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Process ID must be nonzero",
        ));
    }
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    {
        #[cfg(target_os = "linux")]
        let (identity, native) = crate::platform::linux::openProcess(processId)?;
        #[cfg(target_os = "windows")]
        let (identity, native) = crate::platform::windows::openProcess(processId)?;
        #[cfg(target_os = "macos")]
        let (identity, native) = crate::platform::macos::openProcess(processId)?;
        Ok(processHandle { identity, native })
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Process lifetime backend is unavailable for this OS",
    ))
}

/// Numeric candidates visible to this provider, not retained process identities or owners.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct processSnapshot {
    pub provider: &'static str,
    pub processIds: Vec<u32>,
    /// Native capacity or scan bound was reached; completeness is not established.
    pub truncated: bool,
}
/// Read-only native PID inventory. Zero/kernel PID is omitted. No images, arguments or handles
/// are collected. Process creation/exit and visibility restrictions can change this snapshot.
/// Deadline is cooperative; synchronous filesystem/native work can return late.
pub fn listProcesses(
    timeout: std::time::Duration,
    maxRecords: usize,
) -> io::Result<processSnapshot> {
    if timeout.is_zero() || !(1..=16384).contains(&maxRecords) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Process inventory needs a positive deadline and 1..=16384 record limit",
        ));
    }
    let deadline = std::time::Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Process inventory deadline overflows",
            )
        })?;
    super::timeout::remaining(deadline)?;
    #[cfg(target_os = "linux")]
    let result = crate::platform::linux::listProcesses(deadline, maxRecords);
    #[cfg(target_os = "windows")]
    let result = crate::platform::windows::listProcesses(deadline, maxRecords);
    #[cfg(target_os = "macos")]
    let result = crate::platform::macos::listProcesses(deadline, maxRecords);
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    let result = Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Process inventory backend unavailable",
    ));
    super::timeout::remaining(deadline)?;
    result
}

pub(crate) fn finishProcessList(
    provider: &'static str,
    mut processIds: Vec<u32>,
    maxRecords: usize,
    nativeFull: bool,
) -> processSnapshot {
    processIds.retain(|value| *value != 0);
    processIds.sort_unstable();
    processIds.dedup();
    let truncated = nativeFull || processIds.len() > maxRecords;
    processIds.truncate(maxRecords);
    processSnapshot {
        provider,
        processIds,
        truncated,
    }
}

#[cfg(test)]
mod inventoryChecks {
    use super::*;
    #[test]
    fn boundedCandidatesPreserveIncompleteEvidence() {
        let result = finishProcessList("fixture", vec![0, 9, 2, 9, 4], 2, false);
        assert_eq!(result.processIds, [2, 4]);
        assert!(result.truncated);
        assert!(finishProcessList("fixture", vec![0], 2, true).truncated);
    }
}
