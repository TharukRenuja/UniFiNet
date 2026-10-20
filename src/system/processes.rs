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
