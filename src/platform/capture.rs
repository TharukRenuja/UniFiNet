//! Maintained pcap bindings own native memory and handles; no raw capture handle escapes.
#![allow(non_snake_case, non_camel_case_types)]
use crate::observe::capture::{
    captureDevice, captureDevices, captureOptions, captureStatistics, captureTimestamp,
    capturedPacket,
};
use pcap::{Active, Capture, Device};
use std::io;
fn nativeError(error: pcap::Error) -> io::Error {
    let kind = match &error {
        pcap::Error::ErrnoError(code) => return io::Error::from_raw_os_error(code.0),
        pcap::Error::IoError(kind) => *kind,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, error)
}
fn networkDevice(name: &str) -> io::Result<bool> {
    let lower = name.to_ascii_lowercase();
    if [
        "rpcap:",
        "nfqueue",
        "nflog",
        "dbus-",
        "bluetooth-monitor",
        "pktap",
    ]
    .iter()
    .any(|prefix| lower.starts_with(prefix))
    {
        return Ok(false);
    }
    #[cfg(target_os = "windows")]
    {
        Ok(lower.starts_with(r"\device\npf_"))
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        #[cfg(target_os = "linux")]
        if name == "any" {
            return Ok(true);
        }
        let name = std::ffi::CString::new(name)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if unsafe { libc::if_nametoindex(name.as_ptr()) } != 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        if [Some(libc::ENXIO), Some(libc::ENODEV)].contains(&error.raw_os_error()) {
            Ok(false)
        } else {
            Err(error)
        }
    }
}
pub(crate) fn listDevices(limit: usize) -> io::Result<captureDevices> {
    let devices = Device::list().map_err(nativeError)?;
    let mut truncated = false;
    let mut records = Vec::new();
    for device in devices {
        if device.name.is_empty()
            || device.name.len() > 1024
            || device.name.to_ascii_lowercase().starts_with("rpcap:")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid native local capture device",
            ));
        }
        if !networkDevice(&device.name)? {
            continue;
        }
        if records.len() == limit {
            truncated = true;
            break;
        }
        records.push(captureDevice {
            isLoopback: device.flags.is_loopback(),
            name: device.name,
        });
    }
    Ok(captureDevices { records, truncated })
}
pub(crate) struct session {
    capture: Capture<Active>,
    snapshotLength: u32,
    linkType: i32,
}
pub(crate) fn open(options: &captureOptions) -> io::Result<session> {
    let devices = listDevices(4096)?;
    if devices.truncated {
        return Err(io::Error::other(
            "Native capture device listing is incomplete",
        ));
    }
    if !devices
        .records
        .iter()
        .any(|device| device.name == options.device)
    {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Requested local capture device is not listed",
        ));
    }
    let mut capture = Capture::from_device(options.device.as_str())
        .map_err(nativeError)?
        .promisc(false)
        .snaplen(options.snapshotLength as i32)
        .buffer_size(options.bufferBytes as i32)
        .timeout(1)
        .open()
        .map_err(nativeError)?
        .setnonblock()
        .map_err(nativeError)?;
    capture.filter(&options.filter, true).map_err(nativeError)?;
    let linkType = capture.get_datalink().0;
    if linkType < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Native capture link type unavailable",
        ));
    }
    Ok(session {
        capture,
        snapshotLength: options.snapshotLength,
        linkType,
    })
}
fn packet<'a>(
    packet: pcap::Packet<'a>,
    snapshotLength: u32,
    linkType: i32,
) -> io::Result<capturedPacket<'a>> {
    let header = packet.header;
    let micros = u32::try_from(header.ts.tv_usec).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid native capture timestamp",
        )
    })?;
    if micros >= 1_000_000
        || header.caplen > snapshotLength
        || header.caplen > header.len
        || header.caplen as usize != packet.data.len()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Native packet timestamp/length exceeds capture contract",
        ));
    }
    Ok(capturedPacket {
        timestamp: captureTimestamp {
            seconds: header.ts.tv_sec as i64,
            microseconds: micros,
        },
        reportedLength: header.len,
        capturedLength: header.caplen,
        linkType,
        data: packet.data,
    })
}
impl session {
    pub(crate) fn pollPacket(&mut self) -> io::Result<Option<capturedPacket<'_>>> {
        match self.capture.next_packet() {
            Ok(value) => Ok(Some(packet(value, self.snapshotLength, self.linkType)?)),
            Err(pcap::Error::TimeoutExpired) => Ok(None),
            Err(error) => Err(nativeError(error)),
        }
    }
    pub(crate) fn getStatistics(&mut self) -> io::Result<captureStatistics> {
        let stats = self.capture.stats().map_err(nativeError)?;
        Ok(captureStatistics {
            nativeReceived: stats.received,
            nativeDropped: stats.dropped,
            nativeInterfaceDropped: stats.if_dropped,
        })
    }
}

#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn packetViewsValidateBoundsAndRedactPayload() {
        let data = b"secret";
        let mut header: pcap::PacketHeader = unsafe { std::mem::zeroed() };
        header.caplen = data.len() as u32;
        header.len = 100;
        header.ts.tv_sec = 42;
        header.ts.tv_usec = 123;
        let view = packet(pcap::Packet::new(&header, data), 64, 1).unwrap();
        assert_eq!(view.timestamp.seconds, 42);
        assert_eq!(view.timestamp.microseconds, 123);
        assert_eq!(view.data, data);
        assert_eq!(view.reportedLength, 100);
        assert!(!format!("{view:?}").contains("secret"));
        assert!(packet(pcap::Packet::new(&header, data), 1, 1).is_err());
        header.len = 1;
        assert!(packet(pcap::Packet::new(&header, data), 64, 1).is_err());
        header.len = 100;
        header.ts.tv_usec = 1_000_000;
        assert!(packet(pcap::Packet::new(&header, data), 64, 1).is_err());
    }
    #[test]
    fn nativeIoErrorKindRemainsAvailable() {
        assert_eq!(
            nativeError(pcap::Error::IoError(io::ErrorKind::PermissionDenied)).kind(),
            io::ErrorKind::PermissionDenied
        );
    }
    #[test]
    fn auxiliaryAndRemoteSourcesAreNeverNetworkDevices() {
        for name in [
            "rpcap://remote/device",
            "nfqueue",
            "nflog:1",
            "dbus-session",
            "bluetooth-monitor",
            "pktap,all",
        ] {
            assert!(!networkDevice(name).unwrap());
        }
    }
}
