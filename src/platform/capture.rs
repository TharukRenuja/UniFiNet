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
    #[cfg(all(not(windows), target_pointer_width = "64"))]
    let seconds = header.ts.tv_sec;
    #[cfg(any(windows, target_pointer_width = "32"))]
    let seconds = i64::from(header.ts.tv_sec);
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
            seconds,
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

#[cfg(feature = "packetInfo")]
use crate::observe::packet::{
    cooked2Payload, cookedPayload, etherPayload, loopbackPayload, pppPayload, pppoePayload,
    radiotapPayload, wifiPayload,
};

#[cfg(feature = "packetInfo")]
pub(crate) fn decodeMetadata(
    linkType: i32,
    bytes: &[u8],
) -> io::Result<crate::observe::packet::ipSnapshot> {
    let invalid = |error| io::Error::new(io::ErrorKind::InvalidData, error);
    let ip = match linkType {
        1 => {
            let link =
                etherparse::Ethernet2Slice::from_slice_without_fcs(bytes).map_err(invalid)?;
            etherPayload(link.ether_type().0, link.payload_slice())?
        }
        9 => pppPayload(bytes)?,
        51 => pppoePayload(bytes, false)?,
        12 => bytes, // Native DLT_RAW is 12 on supported hosts; savefile LINKTYPE_RAW is 101.
        105 => wifiPayload(bytes)?,
        127 => wifiPayload(radiotapPayload(bytes)?)?,
        228 => etherPayload(0x0800, bytes)?,
        229 => etherPayload(0x86dd, bytes)?,
        0 => {
            if bytes.len() < 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Truncated native loopback header",
                ));
            }
            #[cfg(target_os = "linux")]
            let ipv6Family = 10;
            #[cfg(target_os = "macos")]
            let ipv6Family = 30;
            #[cfg(target_os = "windows")]
            let ipv6Family = 24; // Npcap's documented loopback family, not Winsock AF_INET6.
            let family = u32::from_ne_bytes(bytes[..4].try_into().unwrap());
            etherPayload(
                if family == 2 {
                    0x0800
                } else if family == ipv6Family {
                    0x86dd
                } else {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "Unknown native loopback family",
                    ));
                },
                &bytes[4..],
            )?
        }
        108 => loopbackPayload(bytes, false)?, // DLT_LOOP family header uses network byte order.
        113 => {
            if bytes.len() < 16
                || u16::from_be_bytes([bytes[0], bytes[1]]) > 4
                || u16::from_be_bytes([bytes[4], bytes[5]]) > 8
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Invalid cooked v1 capture header",
                ));
            }
            cookedPayload(
                u16::from_be_bytes([bytes[2], bytes[3]]),
                u16::from_be_bytes([bytes[14], bytes[15]]),
                &bytes[16..],
            )?
        }
        276 => cooked2Payload(bytes)?,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Native capture layout is unsupported",
            ));
        }
    };
    crate::observe::packet::decodeIpSnapshot(ip)
}

#[cfg(test)]
mod checks {
    use super::*;
    #[cfg(feature = "packetInfo")]
    #[test]
    fn nativeLayoutsAgreeAndRejectMislabeling() {
        for ipv6 in [false, true] {
            let mut ip = Vec::new();
            let builder = if ipv6 {
                etherparse::PacketBuilder::ipv6([1; 16], [2; 16], 64).udp(123, 456)
            } else {
                etherparse::PacketBuilder::ipv4([1, 2, 3, 4], [5, 6, 7, 8], 64).udp(123, 456)
            };
            builder.write(&mut ip, &[42; 100]).unwrap();
            let expected = decodeMetadata(12, &ip).unwrap();
            for header in [
                vec![0, if ipv6 { 0x57 } else { 0x21 }],
                vec![0xff, 0x03, if ipv6 { 0x57 } else { 0x21 }],
            ] {
                let mut ppp = header.clone();
                ppp.extend(&ip);
                assert_eq!(decodeMetadata(9, &ppp).unwrap(), expected);
                let headers = if ipv6 { 48 } else { 28 };
                let partial = decodeMetadata(9, &ppp[..header.len() + headers]).unwrap();
                assert!(partial.incompletePayload);
                assert_eq!(partial.metadata, expected.metadata);
            }
            let mut pppoe = vec![0x11, 0, 0, 1];
            pppoe.extend_from_slice(&((ip.len() + 2) as u16).to_be_bytes());
            pppoe.extend_from_slice(&[0, if ipv6 { 0x57 } else { 0x21 }]);
            pppoe.extend_from_slice(&ip);
            assert_eq!(decodeMetadata(51, &pppoe).unwrap(), expected);
            let headers = if ipv6 { 48 } else { 28 };
            let partial = decodeMetadata(51, &pppoe[..8 + headers]).unwrap();
            assert!(partial.incompletePayload);
            assert_eq!(partial.metadata, expected.metadata);
            for end in 0..8 + headers {
                assert!(decodeMetadata(51, &pppoe[..end]).is_err());
            }
            pppoe[4..6].copy_from_slice(&((headers + 2) as u16).to_be_bytes());
            assert!(decodeMetadata(51, &pppoe[..8 + headers]).is_err());
            assert_eq!(expected.metadata.destinationPort, Some(456));
            let protocol = if ipv6 { 0x86ddu16 } else { 0x0800u16 };
            let mut ethernet = vec![0; 12];
            ethernet.extend(protocol.to_be_bytes());
            ethernet.extend(&ip);
            assert_eq!(decodeMetadata(1, &ethernet).unwrap(), expected);
            let mut wifi = vec![0x08, 0];
            wifi.extend([0; 22]);
            wifi.extend([0xaa, 0xaa, 0x03, 0, 0, 0]);
            wifi.extend(protocol.to_be_bytes());
            wifi.extend(&ip);
            assert_eq!(decodeMetadata(105, &wifi).unwrap(), expected);
            let mut radiotap = vec![0, 0, 8, 0, 0, 0, 0, 0];
            radiotap.extend(&wifi);
            assert_eq!(decodeMetadata(127, &radiotap).unwrap(), expected);
            let mut vlan = ethernet[..12].to_vec();
            vlan.extend([0x81, 0, 0, 1]);
            vlan.extend(&ethernet[12..]);
            assert_eq!(decodeMetadata(1, &vlan).unwrap(), expected);
            let mut cooked = vec![0, 0, 0, 1, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0];
            cooked.extend(protocol.to_be_bytes());
            cooked.extend(&ip);
            assert_eq!(decodeMetadata(113, &cooked).unwrap(), expected);
            cooked[2..4].copy_from_slice(&772u16.to_be_bytes());
            assert_eq!(decodeMetadata(113, &cooked).unwrap(), expected);
            let mut cooked2 = protocol.to_be_bytes().to_vec();
            cooked2.extend([0, 0, 0, 0, 0, 1, 0, 1, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0]);
            cooked2.extend(&ip);
            assert_eq!(decodeMetadata(276, &cooked2).unwrap(), expected);
            cooked2[8..10].copy_from_slice(&772u16.to_be_bytes());
            assert_eq!(decodeMetadata(276, &cooked2).unwrap(), expected);
            for offset in [2, 10, 11] {
                let mut invalid = cooked2.clone();
                invalid[offset] = 255;
                assert!(decodeMetadata(276, &invalid).is_err());
            }
            let mut invalid = cooked2.clone();
            invalid[4..8].fill(0);
            assert!(decodeMetadata(276, &invalid).is_err());
            for length in 0..20 {
                assert!(decodeMetadata(276, &cooked2[..length]).is_err());
            }
            cooked2[2] = 1;
            assert!(decodeMetadata(276, &cooked2).is_err());
            #[cfg(target_os = "linux")]
            let ipv6Family = 10u32;
            #[cfg(target_os = "macos")]
            let ipv6Family = 30u32;
            #[cfg(target_os = "windows")]
            let ipv6Family = 24u32;
            let mut loopback = if ipv6 { ipv6Family } else { 2 }.to_ne_bytes().to_vec();
            loopback.extend(&ip);
            assert_eq!(decodeMetadata(0, &loopback).unwrap(), expected);
            for family in if ipv6 {
                vec![10u32, 24, 28, 30]
            } else {
                vec![2]
            } {
                let mut networkLoopback = family.to_be_bytes().to_vec();
                networkLoopback.extend(&ip);
                assert_eq!(decodeMetadata(108, &networkLoopback).unwrap(), expected);
                let headers = if ipv6 { 48 } else { 28 };
                assert!(
                    decodeMetadata(108, &networkLoopback[..4 + headers])
                        .unwrap()
                        .incompletePayload
                );
                for length in 0..4 {
                    assert!(decodeMetadata(108, &networkLoopback[..length]).is_err());
                }
                networkLoopback[4] = if ipv6 { 0x45 } else { 0x60 };
                assert!(decodeMetadata(108, &networkLoopback).is_err());
            }
            assert_eq!(
                decodeMetadata(108, &[0; 4]).unwrap_err().kind(),
                io::ErrorKind::Unsupported
            );
            assert!(decodeMetadata(101, &ip).is_err());
            assert!(decodeMetadata(if ipv6 { 228 } else { 229 }, &ip).is_err());
            for length in 0..14 {
                assert!(decodeMetadata(1, &ethernet[..length]).is_err());
            }
            assert!(decodeMetadata(1, &vlan[..16]).is_err());
        }
    }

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
        for seconds in [i32::MIN, -1, 0, i32::MAX] {
            header.ts.tv_sec = seconds.into();
            let view = packet(pcap::Packet::new(&header, data), 64, 1).unwrap();
            assert_eq!(view.timestamp.seconds, i64::from(seconds));
        }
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
