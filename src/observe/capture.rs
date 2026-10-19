//! Explicit local raw packet capture. Bytes can contain sensitive payloads; nothing is logged or saved.
#![allow(non_snake_case, non_camel_case_types)]
use std::{fmt, io};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct captureDevice {
    pub name: String,
    pub isLoopback: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct captureDevices {
    pub records: Vec<captureDevice>,
    pub truncated: bool,
}
#[derive(Clone)]
pub struct captureOptions {
    pub device: String,
    /// Required native BPF expression, not an authorization boundary.
    pub filter: String,
    pub snapshotLength: u32,
    /// Requested kernel buffer allocation, not a hard bound on all native internal memory.
    pub bufferBytes: u32,
}
/// Validates explicit local capture options without opening a device or requesting authorization.
pub fn validateCaptureOptions(options: &captureOptions) -> io::Result<()> {
    if options.device.is_empty()
        || options.device.len() > 1024
        || options.device.contains('\0')
        || options.device.to_ascii_lowercase().starts_with("rpcap:")
        || options.filter.trim().is_empty()
        || options.filter.len() > 4096
        || options.filter.contains('\0')
        || options.snapshotLength == 0
        || options.snapshotLength > 65535
        || !(65536..=16 * 1024 * 1024).contains(&options.bufferBytes)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Capture needs an explicit local device/filter and bounded snapshot/buffer sizes",
        ));
    }
    Ok(())
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct captureTimestamp {
    pub seconds: i64,
    pub microseconds: u32,
}
/// Data borrows the native buffer until the next mutable session operation; not a retained packet.
/// Lengths refer to the native capture link type, not IP/application/process bytes or physical wire proof.
pub struct capturedPacket<'a> {
    pub timestamp: captureTimestamp,
    pub reportedLength: u32,
    pub capturedLength: u32,
    pub linkType: i32,
    pub data: &'a [u8],
}
#[cfg(all(
    feature = "packetInfo",
    any(target_os = "linux", target_os = "windows", target_os = "macos")
))]
impl capturedPacket<'_> {
    /// Decodes this host's native capture layout, not foreign savefile LINKTYPE numbers.
    /// Keeps incomplete IP payload explicit; still requires complete transport headers.
    pub fn decodeMetadata(&self) -> io::Result<super::packet::ipSnapshot> {
        if self.data.len() != self.capturedLength as usize
            || self.capturedLength > self.reportedLength
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Capture record length mismatch",
            ));
        }
        crate::platform::capture::decodeMetadata(self.linkType, self.data)
    }
}

impl fmt::Debug for capturedPacket<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("capturedPacket")
            .field("reportedLength", &self.reportedLength)
            .field("capturedLength", &self.capturedLength)
            .field("linkType", &self.linkType)
            .finish_non_exhaustive()
    }
}
/// Raw pcap counter values. Availability/meaning/filter scope vary; zero is not proof of no loss.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct captureStatistics {
    pub nativeReceived: u32,
    pub nativeDropped: u32,
    pub nativeInterfaceDropped: u32,
}
pub struct captureSession {
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    native: crate::platform::capture::session,
}
#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
fn unavailable() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "Native capture backend is unavailable for this OS",
    )
}
/// Lists local native device names only, without opening a capture or returning addresses/descriptions.
/// The native library allocates its device list before the output limit can be checked.
pub fn listCaptureDevices(limit: usize) -> io::Result<captureDevices> {
    if limit == 0 || limit > 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Capture device limit must be 1..=4096",
        ));
    }
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    {
        crate::platform::capture::listDevices(limit)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        Err(unavailable())
    }
}
/// Opens an explicitly selected listed local device in non-promiscuous, non-blocking mode.
/// Native filter installation follows activation; pre-filter acquisition inside native buffers is possible.
/// No packet is returned before the filter succeeds. Setup is synchronous without a hard deadline.
pub fn openCapture(options: &captureOptions) -> io::Result<captureSession> {
    validateCaptureOptions(options)?;
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    {
        Ok(captureSession {
            native: crate::platform::capture::open(options)?,
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        Err(unavailable())
    }
}
impl captureSession {
    /// Reads at most one packet without waiting for arrivals. None means no packet ready now.
    /// Does not prove no traffic, absence of drops or uninterrupted capture coverage.
    pub fn pollPacket(&mut self) -> io::Result<Option<capturedPacket<'_>>> {
        #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
        {
            self.native.pollPacket()
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        {
            Err(unavailable())
        }
    }
    pub fn getStatistics(&mut self) -> io::Result<captureStatistics> {
        #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
        {
            self.native.getStatistics()
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        {
            Err(unavailable())
        }
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn invalidCaptureOptionsFailBeforeActivation() {
        let valid = captureOptions {
            device: "lo".into(),
            filter: "udp port 9".into(),
            snapshotLength: 64,
            bufferBytes: 65536,
        };
        validateCaptureOptions(&valid).unwrap();
        for mode in 0..9 {
            let mut invalid = valid.clone();
            match mode {
                0 => invalid.device.clear(),
                1 => invalid.device = "rpcap://remote/device".into(),
                2 => invalid.filter.clear(),
                3 => invalid.filter = "x\0y".into(),
                4 => invalid.snapshotLength = 0,
                5 => invalid.snapshotLength = 65536,
                6 => invalid.bufferBytes = 1,
                7 => invalid.bufferBytes = 16 * 1024 * 1024 + 1,
                _ => invalid.filter = "x".repeat(4097),
            }
            assert!(openCapture(&invalid).is_err());
        }
    }
    #[cfg(all(
        feature = "packetInfo",
        any(target_os = "linux", target_os = "windows", target_os = "macos")
    ))]
    #[test]
    fn metadataRejectsInconsistentPublicRecordLengths() {
        let mut packet = capturedPacket {
            timestamp: captureTimestamp {
                seconds: 0,
                microseconds: 0,
            },
            reportedLength: 0,
            capturedLength: 1,
            linkType: 101,
            data: &[0],
        };
        assert_eq!(
            packet.decodeMetadata().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        packet.reportedLength = 1;
        packet.capturedLength = 0;
        assert_eq!(
            packet.decodeMetadata().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
