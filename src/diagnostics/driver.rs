//! Explicit installed-driver inspection; no quota session or packet processing.
#![allow(non_snake_case, non_camel_case_types)]
use std::{io, path::Path};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct packetDriverVersion {
    pub major: u64,
    pub minor: u64,
}
/// Loads an explicitly trusted local DLL and opens a false-filter NETWORK handle with NO_INSTALL.
/// DLL loading executes code: authorize/custody-check the path outside untrusted IPC first.
/// This does not validate signatures, install/elevate, capture packets or establish runtime quota support.
/// Native operations may block; only driver major version 2 is accepted. Close errors propagate.
pub fn probeWindowsPacketDriver(trustedDll: &Path) -> io::Result<packetDriverVersion> {
    #[cfg(windows)]
    {
        crate::platform::windows::divert::probe(trustedDll)
    }
    #[cfg(not(windows))]
    {
        let _ = trustedDll;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows packet driver inspection unavailable",
        ))
    }
}
#[cfg(any(windows, test))]
pub(crate) fn validateDriverPath(path: &[u16]) -> io::Result<()> {
    let separator = |value: u16| value == 47 || value == 92;
    if !(4..=32766).contains(&path.len())
        || !matches!(path[0],65..=90|97..=122)
        || path[1] != 58
        || !separator(path[2])
        || path.iter().any(|value| *value < 32)
        || path[3..].split(|value| separator(*value)).any(|part| {
            part.is_empty()
                || part == [46]
                || part == [46, 46]
                || part.contains(&58)
                || matches!(part.last(), Some(32 | 46))
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected a bounded explicit local drive DLL path without ambiguous components",
        ));
    }
    Ok(())
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn driverPathRejectsRemoteRelativeAndAmbiguousInputs() {
        for value in [r"C:\trusted\WinDivert.dll", "D:/trusted/WinDivert.dll"] {
            validateDriverPath(&value.encode_utf16().collect::<Vec<_>>()).unwrap();
        }
        for value in [
            "",
            r"WinDivert.dll",
            r"C:WinDivert.dll",
            r"\\server\share\WinDivert.dll",
            r"\\?\C:\WinDivert.dll",
            r"C:\..\WinDivert.dll",
            r"C:\.\WinDivert.dll",
            r"C:\trusted\\WinDivert.dll",
            r"C:\trusted\WinDivert.dll:stream",
            r"C:\trusted.\WinDivert.dll",
            "C:/trusted/WinDivert.dll ",
            "C:/trusted/WinDivert.dll\0",
        ] {
            assert!(
                validateDriverPath(&value.encode_utf16().collect::<Vec<_>>()).is_err(),
                "{value}"
            );
        }
        assert!(validateDriverPath(&vec![65; 32767]).is_err());
    }
}

/// Explicit false-filter receive/cancel/drain diagnostic. No packets are captured.
/// wait must be positive and <=60s; cancellation completion/cleanup can exceed that wait.
/// The trusted DLL/driver requirements of probeWindowsPacketDriver also apply.
pub fn probeWindowsPacketCancellation(
    trustedDll: &Path,
    wait: std::time::Duration,
) -> io::Result<std::time::Duration> {
    let milliseconds = cancellationWait(wait)?;
    #[cfg(windows)]
    {
        crate::platform::windows::divert::probeCancellation(trustedDll, milliseconds)
    }
    #[cfg(not(windows))]
    {
        let _ = (trustedDll, milliseconds);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows packet cancellation inspection unavailable",
        ))
    }
}
pub(crate) fn cancellationWait(wait: std::time::Duration) -> io::Result<u32> {
    if wait.is_zero() || wait > std::time::Duration::from_secs(60) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Cancellation probe wait must be positive and at most60 seconds",
        ));
    }
    Ok(wait.as_nanos().div_ceil(1_000_000) as u32)
}
#[cfg(test)]
mod cancellationChecks {
    use super::*;
    use std::time::Duration;
    #[test]
    fn cancellationWaitRejectsInvalidBeforeNativeWorkAndRoundsUp() {
        for value in [Duration::ZERO, Duration::from_secs(61), Duration::MAX] {
            assert!(probeWindowsPacketCancellation(Path::new("untrusted"), value).is_err());
            assert!(cancellationWait(value).is_err());
        }
        assert_eq!(cancellationWait(Duration::from_nanos(1)).unwrap(), 1);
        assert_eq!(cancellationWait(Duration::from_micros(1001)).unwrap(), 2);
        assert_eq!(cancellationWait(Duration::from_secs(60)).unwrap(), 60_000);
    }
}
