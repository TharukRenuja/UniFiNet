//! Pure metadata extraction from complete capture records; no payload is retained.
#![allow(non_snake_case, non_camel_case_types)]
use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use std::{io, net::IpAddr};

/// Select the actual byte layout; native DLT numbers and savefile LINKTYPE numbers can differ.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum packetFormat {
    ethernet,
    rawIp,
    linuxSll,
    linuxSll2,
    /// Four-byte source-host family header (LINKTYPE_NULL), explicitly little endian.
    loopbackLittleEndian,
    /// Four-byte big-endian family header (LINKTYPE_LOOP or big-endian LINKTYPE_NULL).
    loopbackBigEndian,
    /// Unencrypted IEEE 802.11 data frames carrying RFC 1042 LLC/SNAP IP.
    ieee80211,
    /// Radiotap metadata followed by an unencrypted IEEE 802.11 data frame.
    radiotap,
    /// Libpcap PPP layout, with optional ff03 address/control and compressed protocol field.
    ppp,
    /// PPPoE session header and payload, excluding the Ethernet header.
    pppoe,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct packetMetadata {
    pub sourceAddress: IpAddr,
    pub destinationAddress: IpAddr,
    /// Final parsed IP protocol after supported extension headers, not an application protocol.
    pub ipProtocol: u8,
    pub sourcePort: Option<u16>,
    pub destinationPort: Option<u16>,
    pub fragmented: bool,
}

/// Decodes explicitly selected Ethernet, raw IP, PPP/PPPoE, loopback, Linux cooked or Wi-Fi layouts.
/// Requires complete declared IP/transport lengths; no checksum validation or reassembly.
/// Unsupported links/non-IP records are errors. Loopback byte order must match the capture source.
pub fn decodePacket(format: packetFormat, data: &[u8]) -> io::Result<packetMetadata> {
    if data.len() > 65599 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Packet exceeds supported non-jumbo record size",
        ));
    }
    let parsed = match format {
        packetFormat::ethernet => SlicedPacket::from_ethernet(data),
        packetFormat::linuxSll => SlicedPacket::from_linux_sll(data),
        packetFormat::rawIp => SlicedPacket::from_ip(data),
        packetFormat::linuxSll2 => SlicedPacket::from_ip(cooked2Payload(data)?),
        packetFormat::ppp => SlicedPacket::from_ip(pppPayload(data)?),
        packetFormat::pppoe => SlicedPacket::from_ip(pppoePayload(data, true)?),
        packetFormat::loopbackLittleEndian => SlicedPacket::from_ip(loopbackPayload(data, true)?),
        packetFormat::loopbackBigEndian => SlicedPacket::from_ip(loopbackPayload(data, false)?),
        packetFormat::ieee80211 => SlicedPacket::from_ip(wifiPayload(data)?),
        packetFormat::radiotap => SlicedPacket::from_ip(wifiPayload(radiotapPayload(data)?)?),
    }
    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let net = parsed.net.as_ref().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "Packet has no supported IP header",
        )
    })?;
    let (sourceAddress, destinationAddress) = match net {
        NetSlice::Ipv4(ip) => (
            IpAddr::V4(ip.header().source_addr()),
            IpAddr::V4(ip.header().destination_addr()),
        ),
        NetSlice::Ipv6(ip) => (
            IpAddr::V6(ip.header().source_addr()),
            IpAddr::V6(ip.header().destination_addr()),
        ),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Packet is not IP",
            ));
        }
    };
    let payload = net
        .ip_payload_ref()
        .expect("IP variants have payload descriptors");
    let ports = if payload.fragmented {
        None
    } else {
        match parsed.transport.as_ref() {
            Some(TransportSlice::Tcp(tcp)) => Some((tcp.source_port(), tcp.destination_port())),
            Some(TransportSlice::Udp(udp)) => Some((udp.source_port(), udp.destination_port())),
            _ => None,
        }
    };
    Ok(packetMetadata {
        sourceAddress,
        destinationAddress,
        ipProtocol: payload.ip_number.0,
        sourcePort: ports.map(|ports| ports.0),
        destinationPort: ports.map(|ports| ports.1),
        fragmented: payload.fragmented,
    })
}

/// Header metadata from a raw IP snapshot, with missing payload explicitly reported.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ipSnapshot {
    pub metadata: packetMetadata,
    pub incompletePayload: bool,
}

/// Requires complete IP extension and TCP/UDP headers, but allows omitted payload bytes.
/// Raw IP layout only; caller must remove the correct link header first.
pub fn decodeIpSnapshot(data: &[u8]) -> io::Result<ipSnapshot> {
    use etherparse::{Ipv4HeaderSlice, Ipv6HeaderSlice, LaxNetSlice, LaxSlicedPacket};
    fn invalid(error: impl std::error::Error + Send + Sync + 'static) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, error)
    }
    if data.len() > 65575 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Jumbo snapshots are unsupported",
        ));
    }
    let declaredLength = match data.first().map(|byte| byte >> 4) {
        Some(4) => {
            let header = Ipv4HeaderSlice::from_slice(data).map_err(invalid)?;
            let length = usize::from(header.total_len());
            if length < header.slice().len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "IPv4 total length is smaller than its header",
                ));
            }
            length
        }
        Some(6) => {
            40 + usize::from(
                Ipv6HeaderSlice::from_slice(data)
                    .map_err(invalid)?
                    .payload_length(),
            )
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Snapshot has no valid IP version",
            ));
        }
    };
    let bytes = &data[..data.len().min(declaredLength)];
    let parsed = LaxSlicedPacket::from_ip(bytes).map_err(invalid)?;
    if let Some((error, _)) = parsed.stop_err {
        return Err(invalid(error));
    }
    let net = parsed
        .net
        .as_ref()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Missing IP snapshot header"))?;
    let (sourceAddress, destinationAddress) = match net {
        LaxNetSlice::Ipv4(ip) => (
            IpAddr::V4(ip.header().source_addr()),
            IpAddr::V4(ip.header().destination_addr()),
        ),
        LaxNetSlice::Ipv6(ip) => (
            IpAddr::V6(ip.header().source_addr()),
            IpAddr::V6(ip.header().destination_addr()),
        ),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Snapshot is not IP",
            ));
        }
    };
    let payload = net
        .ip_payload_ref()
        .expect("IP variants have payload descriptors");
    let ports = if payload.fragmented {
        None
    } else {
        match parsed.transport.as_ref() {
            Some(TransportSlice::Tcp(tcp)) => Some((tcp.source_port(), tcp.destination_port())),
            Some(TransportSlice::Udp(udp)) => {
                // Lax UDP permits inconsistent lengths; do not turn those into valid header evidence.
                let offset = (payload.payload.as_ptr() as usize)
                    .checked_sub(bytes.as_ptr() as usize)
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "UDP snapshot offset is invalid")
                    })?;
                let available = declaredLength.checked_sub(offset).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "UDP exceeds declared IP length")
                })?;
                if udp.length() < 8 || usize::from(udp.length()) > available {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "UDP length conflicts with IP length",
                    ));
                }
                Some((udp.source_port(), udp.destination_port()))
            }
            _ => None,
        }
    };
    Ok(ipSnapshot {
        metadata: packetMetadata {
            sourceAddress,
            destinationAddress,
            ipProtocol: payload.ip_number.0,
            sourcePort: ports.map(|value| value.0),
            destinationPort: ports.map(|value| value.1),
            fragmented: payload.fragmented,
        },
        incompletePayload: data.len() < declaredLength,
    })
}

#[cfg(test)]
mod checks {
    use super::*;
    use etherparse::PacketBuilder;
    #[test]
    fn loopbackByteOrderFamiliesAndInvalidHeaders() {
        for littleEndian in [false, true] {
            let format = if littleEndian {
                packetFormat::loopbackLittleEndian
            } else {
                packetFormat::loopbackBigEndian
            };
            for family in [2u32, 10, 24, 28, 30] {
                let mut ip = Vec::new();
                let builder = if family == 2 {
                    PacketBuilder::ipv4([127, 0, 0, 1], [127, 0, 0, 2], 64).udp(123, 456)
                } else {
                    PacketBuilder::ipv6([1; 16], [2; 16], 64).udp(123, 456)
                };
                builder.write(&mut ip, b"payload").unwrap();
                let expected = decodePacket(packetFormat::rawIp, &ip).unwrap();
                let mut bytes = if littleEndian {
                    family.to_le_bytes()
                } else {
                    family.to_be_bytes()
                }
                .to_vec();
                bytes.extend(&ip);
                assert_eq!(decodePacket(format, &bytes).unwrap(), expected);
                let opposite = if littleEndian {
                    packetFormat::loopbackBigEndian
                } else {
                    packetFormat::loopbackLittleEndian
                };
                assert_eq!(
                    decodePacket(opposite, &bytes).unwrap_err().kind(),
                    io::ErrorKind::Unsupported
                );
                bytes[4] = if family == 2 { 0x60 } else { 0x45 };
                assert_eq!(
                    decodePacket(format, &bytes).unwrap_err().kind(),
                    io::ErrorKind::InvalidData
                );
            }
            for length in 0..4 {
                assert!(decodePacket(format, &vec![0; length]).is_err());
            }
            assert_eq!(
                decodePacket(format, &[0; 4]).unwrap_err().kind(),
                io::ErrorKind::Unsupported
            );
        }
    }

    #[test]
    fn ethernetAndRawIpPreserveEndpointsWithoutPayload() {
        for ipv6 in [false, true] {
            let link = PacketBuilder::ethernet2([1; 6], [2; 6]);
            let builder = if ipv6 {
                link.ipv6([1; 16], [2; 16], 64).udp(123, 456)
            } else {
                link.ipv4([127, 0, 0, 1], [127, 0, 0, 2], 64).udp(123, 456)
            };
            let mut bytes = Vec::new();
            builder.write(&mut bytes, b"sensitivePayload").unwrap();
            let metadata = decodePacket(packetFormat::ethernet, &bytes).unwrap();
            assert_eq!(metadata.sourcePort, Some(123));
            assert_eq!(metadata.destinationPort, Some(456));
            assert_eq!(metadata.ipProtocol, 17);
            assert!(!metadata.fragmented);
            assert_eq!(metadata.sourceAddress.is_ipv6(), ipv6);
            assert!(!format!("{metadata:?}").contains("sensitivePayload"));
            assert_eq!(
                decodePacket(packetFormat::rawIp, &bytes[14..]).unwrap(),
                metadata
            );
            for length in 0..bytes.len() {
                assert!(decodePacket(packetFormat::ethernet, &bytes[..length]).is_err());
            }
        }
    }
    #[test]
    fn fragmentsDoNotInventPorts() {
        let builder = PacketBuilder::ipv4([127, 0, 0, 1], [127, 0, 0, 2], 64).udp(123, 456);
        let mut bytes = Vec::new();
        builder.write(&mut bytes, b"fragment").unwrap();
        bytes[6] = 0x20;
        let metadata = decodePacket(packetFormat::rawIp, &bytes).unwrap();
        assert!(metadata.fragmented);
        assert_eq!(metadata.sourcePort, None);
        assert_eq!(metadata.destinationPort, None);
    }
    #[test]
    fn tcpAndOversizeRecordsAreExplicit() {
        let mut bytes = Vec::new();
        PacketBuilder::ipv6([1; 16], [2; 16], 64)
            .tcp(5, 6, 42, 1024)
            .write(&mut bytes, &[])
            .unwrap();
        let metadata = decodePacket(packetFormat::rawIp, &bytes).unwrap();
        assert_eq!(
            (
                metadata.ipProtocol,
                metadata.sourcePort,
                metadata.destinationPort
            ),
            (6, Some(5), Some(6))
        );
        assert_eq!(
            decodePacket(packetFormat::rawIp, &vec![0; 65600])
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
    }
    #[test]
    fn cookedAndVlanLayoutsPreserveTheSameIpEndpoints() {
        let mut ethernet = Vec::new();
        PacketBuilder::ethernet2([1; 6], [2; 6])
            .ipv4([1, 2, 3, 4], [5, 6, 7, 8], 64)
            .udp(123, 456)
            .write(&mut ethernet, b"data")
            .unwrap();
        let expected = decodePacket(packetFormat::ethernet, &ethernet).unwrap();
        let mut cooked = vec![0, 0, 0, 1, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0];
        cooked.extend_from_slice(&ethernet[14..]);
        assert_eq!(
            decodePacket(packetFormat::linuxSll, &cooked).unwrap(),
            expected
        );
        for length in 0..cooked.len() {
            assert!(decodePacket(packetFormat::linuxSll, &cooked[..length]).is_err());
        }
        let mut vlan = ethernet[..12].to_vec();
        vlan.extend_from_slice(&[0x81, 0, 0, 1]);
        vlan.extend_from_slice(&ethernet[12..]);
        assert_eq!(
            decodePacket(packetFormat::ethernet, &vlan).unwrap(),
            expected
        );
        ethernet[12..14].copy_from_slice(&[0x88, 0xb5]);
        assert_eq!(
            decodePacket(packetFormat::ethernet, &ethernet)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
    }
    #[test]
    fn ipv6FragmentHeadersKeepPortsUnknown() {
        let mut bytes = Vec::new();
        PacketBuilder::ipv6([1; 16], [2; 16], 64)
            .udp(123, 456)
            .write(&mut bytes, b"fragment")
            .unwrap();
        let length = u16::from_be_bytes([bytes[4], bytes[5]]) + 8;
        bytes[4..6].copy_from_slice(&length.to_be_bytes());
        bytes[6] = 44;
        bytes.splice(40..40, [17, 0, 0, 1, 0, 0, 0, 1]);
        let metadata = decodePacket(packetFormat::rawIp, &bytes).unwrap();
        assert!(metadata.fragmented);
        assert_eq!(metadata.ipProtocol, 17);
        assert_eq!(
            (metadata.sourcePort, metadata.destinationPort),
            (None, None)
        );
    }
    #[test]
    fn snapshotsKeepCompleteHeadersAndReportMissingPayload() {
        for ipv6 in [false, true] {
            let builder = if ipv6 {
                PacketBuilder::ipv6([1; 16], [2; 16], 64).udp(123, 456)
            } else {
                PacketBuilder::ipv4([1, 2, 3, 4], [5, 6, 7, 8], 64).udp(123, 456)
            };
            let mut bytes = Vec::new();
            builder.write(&mut bytes, &[42; 512]).unwrap();
            let expected = decodePacket(packetFormat::rawIp, &bytes).unwrap();
            let headers = if ipv6 { 48 } else { 28 };
            for length in 0..headers {
                assert!(decodeIpSnapshot(&bytes[..length]).is_err());
            }
            for length in headers..bytes.len() {
                let snapshot = decodeIpSnapshot(&bytes[..length]).unwrap();
                assert!(snapshot.incompletePayload);
                assert_eq!(snapshot.metadata, expected);
            }
            assert!(!decodeIpSnapshot(&bytes).unwrap().incompletePayload);
            let mut invalid = bytes.clone();
            invalid[headers - 4..headers - 2].copy_from_slice(&7u16.to_be_bytes());
            assert!(decodeIpSnapshot(&invalid[..headers]).is_err());
            invalid[headers - 4..headers - 2].copy_from_slice(&600u16.to_be_bytes());
            assert!(decodeIpSnapshot(&invalid[..headers]).is_err());
        }
    }
    #[test]
    fn tcpSnapshotsRequireTheWholeDeclaredTcpHeader() {
        let mut bytes = Vec::new();
        PacketBuilder::ipv4([1, 2, 3, 4], [5, 6, 7, 8], 64)
            .tcp(123, 456, 42, 1024)
            .write(&mut bytes, &[42; 100])
            .unwrap();
        for length in 20..40 {
            assert!(decodeIpSnapshot(&bytes[..length]).is_err());
        }
        let snapshot = decodeIpSnapshot(&bytes[..40]).unwrap();
        assert!(snapshot.incompletePayload);
        assert_eq!(snapshot.metadata.ipProtocol, 6);
        assert_eq!(snapshot.metadata.destinationPort, Some(456));
        bytes[2..4].copy_from_slice(&10u16.to_be_bytes());
        assert!(decodeIpSnapshot(&bytes).is_err());
    }
    #[test]
    fn snapshotsRequireCompleteIpv6Extensions() {
        let mut bytes = Vec::new();
        PacketBuilder::ipv6([1; 16], [2; 16], 64)
            .udp(123, 456)
            .write(&mut bytes, &[42; 100])
            .unwrap();
        let length = u16::from_be_bytes([bytes[4], bytes[5]]) + 8;
        bytes[4..6].copy_from_slice(&length.to_be_bytes());
        bytes[6] = 0;
        bytes.splice(40..40, [17, 0, 0, 0, 0, 0, 0, 0]);
        for length in 40..56 {
            assert!(decodeIpSnapshot(&bytes[..length]).is_err());
        }
        let snapshot = decodeIpSnapshot(&bytes[..56]).unwrap();
        assert!(snapshot.incompletePayload);
        assert_eq!(snapshot.metadata.destinationPort, Some(456));
        assert_eq!(snapshot.metadata.ipProtocol, 17);
        bytes[41] = 255;
        assert!(decodeIpSnapshot(&bytes[..56]).is_err());
    }
}

pub(crate) fn loopbackPayload(bytes: &[u8], littleEndian: bool) -> io::Result<&[u8]> {
    let header: [u8; 4] = bytes
        .get(..4)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Truncated loopback family header",
            )
        })?
        .try_into()
        .unwrap();
    let family = if littleEndian {
        u32::from_le_bytes(header)
    } else {
        u32::from_be_bytes(header)
    };
    let kind = match family {
        2 => 0x0800,
        // BSD capture family values plus Linux's native AF_INET6 layout.
        10 | 24 | 28 | 30 => 0x86dd,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Unsupported loopback family",
            ));
        }
    };
    etherPayload(kind, &bytes[4..])
}

pub(crate) fn etherPayload(mut kind: u16, mut bytes: &[u8]) -> io::Result<&[u8]> {
    let mut tags = 0;
    while matches!(kind, 0x8100 | 0x88a8) {
        if tags == 3 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Too many capture VLAN tags",
            ));
        }
        if bytes.len() < 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Truncated capture VLAN header",
            ));
        }
        kind = u16::from_be_bytes([bytes[2], bytes[3]]);
        bytes = &bytes[4..];
        tags += 1;
    }
    let version = match kind {
        0x0800 => 4,
        0x86dd => 6,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Capture payload is not supported IP",
            ));
        }
    };
    if bytes.first().map(|byte| byte >> 4) != Some(version) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Capture protocol conflicts with IP version",
        ));
    }
    Ok(bytes)
}
pub(crate) fn cookedPayload(hardware: u16, kind: u16, bytes: &[u8]) -> io::Result<&[u8]> {
    use etherparse::{ArpHardwareId, LinuxSllProtocolType};
    // Linux cooked loopback uses EtherType, but the maintained parser omits ARPHRD_LOOPBACK.
    if hardware == 772 {
        return etherPayload(kind, bytes);
    }
    match LinuxSllProtocolType::try_from((ArpHardwareId::from(hardware), kind)) {
        Ok(LinuxSllProtocolType::EtherType(kind)) => etherPayload(kind.0, bytes),
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Cooked hardware/protocol is unsupported",
        )),
    }
}

pub(crate) fn cooked2Payload(bytes: &[u8]) -> io::Result<&[u8]> {
    if bytes.len() < 20
        || bytes[2..4] != [0, 0]
        || bytes[4..8] == [0, 0, 0, 0]
        || bytes[11] > 8
        || bytes[10] > 4
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid cooked v2 capture header",
        ));
    }
    cookedPayload(
        u16::from_be_bytes([bytes[8], bytes[9]]),
        u16::from_be_bytes([bytes[0], bytes[1]]),
        &bytes[20..],
    )
}

pub(crate) fn radiotapPayload(bytes: &[u8]) -> io::Result<&[u8]> {
    if bytes.len() < 8 || bytes[0] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid Radiotap header",
        ));
    }
    let headerLength = usize::from(u16::from_le_bytes([bytes[2], bytes[3]]));
    if headerLength < 8 || headerLength > bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid Radiotap header length",
        ));
    }
    let mut bitmapOffset = 4;
    loop {
        let word = bytes.get(bitmapOffset..bitmapOffset + 4).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Truncated Radiotap presence bitmap",
            )
        })?;
        bitmapOffset += 4;
        if u32::from_le_bytes(word.try_into().unwrap()) & (1 << 31) == 0 {
            break;
        }
        if bitmapOffset + 4 > headerLength {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Truncated Radiotap extended presence bitmap",
            ));
        }
    }
    Ok(&bytes[headerLength..])
}

pub(crate) fn wifiPayload(bytes: &[u8]) -> io::Result<&[u8]> {
    let frameControl = u16::from_le_bytes(
        bytes
            .get(..2)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Truncated 802.11 header"))?
            .try_into()
            .unwrap(),
    );
    let subtype = ((frameControl >> 4) & 0x0f) as u8;
    let toDs = frameControl & (1 << 8) != 0;
    let fromDs = frameControl & (1 << 9) != 0;
    let qos = subtype & 8 != 0;
    if frameControl & 3 != 0
        || (frameControl >> 2) & 3 != 2
        || subtype & 4 != 0
        || frameControl & (1 << 14) != 0
        || frameControl & (1 << 10) != 0
        || (frameControl & (1 << 15) != 0 && !qos)
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "802.11 frame is not an unfragmented, unencrypted data frame",
        ));
    }
    let mut headerLength = 24 + usize::from(toDs && fromDs) * 6;
    if qos {
        let qosOffset = headerLength;
        let qosControl = bytes.get(qosOffset..qosOffset + 2).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "Truncated 802.11 QoS header")
        })?;
        if u16::from_le_bytes(qosControl.try_into().unwrap()) & (1 << 7) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "802.11 A-MSDU aggregation is unsupported",
            ));
        }
        headerLength += 2;
        if frameControl & (1 << 15) != 0 {
            headerLength += 4;
        }
    }
    let sequenceControl = bytes.get(22..24).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Truncated 802.11 sequence header",
        )
    })?;
    if u16::from_le_bytes(sequenceControl.try_into().unwrap()) & 0x0f != 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "802.11 fragmented frame is unsupported",
        ));
    }
    let payload = bytes.get(headerLength..).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "Truncated 802.11 data header")
    })?;
    if payload.len() < 8 || payload[..6] != [0xaa, 0xaa, 0x03, 0, 0, 0] {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "802.11 payload is not RFC 1042 LLC/SNAP",
        ));
    }
    etherPayload(u16::from_be_bytes([payload[6], payload[7]]), &payload[8..])
}

#[cfg(test)]
mod cooked2Checks {
    use super::*;
    #[test]
    fn completeCookedV2PacketsShareCaptureValidation() {
        for ipv6 in [false, true] {
            let mut ip = Vec::new();
            let builder = if ipv6 {
                etherparse::PacketBuilder::ipv6([1; 16], [2; 16], 64).udp(123, 456)
            } else {
                etherparse::PacketBuilder::ipv4([127, 0, 0, 1], [127, 0, 0, 2], 64).udp(123, 456)
            };
            builder.write(&mut ip, b"private").unwrap();
            let expected = decodePacket(packetFormat::rawIp, &ip).unwrap();
            let mut bytes = vec![0; 20];
            bytes[..2].copy_from_slice(&(if ipv6 { 0x86ddu16 } else { 0x0800u16 }).to_be_bytes());
            bytes[7] = 1;
            bytes[9] = 1;
            bytes[11] = 6;
            bytes.extend(&ip);
            assert_eq!(
                decodePacket(packetFormat::linuxSll2, &bytes).unwrap(),
                expected
            );
            bytes[8..10].copy_from_slice(&772u16.to_be_bytes());
            assert_eq!(
                decodePacket(packetFormat::linuxSll2, &bytes).unwrap(),
                expected
            );
            for length in 0..bytes.len() {
                assert!(decodePacket(packetFormat::linuxSll2, &bytes[..length]).is_err());
            }
            for offset in [2, 10, 11] {
                let mut invalid = bytes.clone();
                invalid[offset] = 255;
                assert!(decodePacket(packetFormat::linuxSll2, &invalid).is_err());
            }
            let mut invalid = bytes.clone();
            invalid[4..8].fill(0);
            assert!(decodePacket(packetFormat::linuxSll2, &invalid).is_err());
            bytes[20] ^= 0x20;
            assert!(decodePacket(packetFormat::linuxSll2, &bytes).is_err());
        }
    }
}

/// Capture PPP excludes serial flags/stuffing; no negotiation, decompression or FCS validation.
pub(crate) fn pppPayload(mut bytes: &[u8]) -> io::Result<&[u8]> {
    if bytes.starts_with(&[0xff, 0x03]) {
        bytes = &bytes[2..];
    }
    let first = *bytes.first().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "Truncated PPP protocol field")
    })?;
    let (protocol, length) = if first & 1 != 0 {
        (u16::from(first), 1)
    } else {
        let second = *bytes.get(1).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "Truncated PPP protocol field")
        })?;
        (u16::from_be_bytes([first, second]), 2)
    };
    let kind = match protocol {
        0x21 => 0x0800,
        0x57 => 0x86dd,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "PPP protocol is not supported IP",
            ));
        }
    };
    etherPayload(kind, &bytes[length..])
}

#[cfg(test)]
mod pppChecks {
    use super::*;
    #[test]
    fn capturePppVariantsShareIpValidationAndSnapshotBounds() {
        for ipv6 in [false, true] {
            let mut ip = Vec::new();
            let builder = if ipv6 {
                etherparse::PacketBuilder::ipv6([1; 16], [2; 16], 64).udp(123, 456)
            } else {
                etherparse::PacketBuilder::ipv4([1, 2, 3, 4], [5, 6, 7, 8], 64).udp(123, 456)
            };
            builder.write(&mut ip, b"private-payload").unwrap();
            let expected = decodePacket(packetFormat::rawIp, &ip).unwrap();
            for framed in [false, true] {
                for compressed in [false, true] {
                    let mut bytes = if framed { vec![0xff, 0x03] } else { Vec::new() };
                    if !compressed {
                        bytes.push(0);
                    }
                    bytes.push(if ipv6 { 0x57 } else { 0x21 });
                    let headerLength = bytes.len();
                    bytes.extend(&ip);
                    assert_eq!(decodePacket(packetFormat::ppp, &bytes).unwrap(), expected);
                    for end in 0..bytes.len() {
                        assert!(decodePacket(packetFormat::ppp, &bytes[..end]).is_err());
                    }
                    let ipHeaders = if ipv6 { 48 } else { 28 };
                    let partial =
                        decodeIpSnapshot(pppPayload(&bytes[..headerLength + ipHeaders]).unwrap())
                            .unwrap();
                    assert!(partial.incompletePayload);
                    assert_eq!(partial.metadata, expected);
                    let mut wrong = bytes.clone();
                    wrong[headerLength] = if ipv6 { 0x45 } else { 0x60 };
                    assert_eq!(
                        decodePacket(packetFormat::ppp, &wrong).unwrap_err().kind(),
                        io::ErrorKind::InvalidData
                    );
                }
            }
        }
        for bytes in [
            &[0xc0, 0x21][..],
            &[0x80, 0x21],
            &[0x00, 0x20],
            &[0x7e, 0xff, 0x03],
            &[0xff, 0x02, 0, 0x21],
        ] {
            assert_eq!(
                pppPayload(bytes).unwrap_err().kind(),
                io::ErrorKind::Unsupported
            );
        }
        for bytes in [&[][..], &[0], &[0xff, 0x03], &[0xff, 0x03, 0]] {
            assert_eq!(
                pppPayload(bytes).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }
}

/// RFC 2516 starts at Protocol-ID; negotiated protocol compression is permitted.
pub(crate) fn pppoePayload(bytes: &[u8], complete: bool) -> io::Result<&[u8]> {
    if bytes.len() < 7
        || bytes[0] != 0x11
        || bytes[1] != 0
        || matches!(u16::from_be_bytes([bytes[2], bytes[3]]), 0 | 0xffff)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid PPPoE session header",
        ));
    }
    let length = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
    if length == 0 || (complete && bytes.len() < 6 + length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Truncated PPPoE payload",
        ));
    }
    let payload = &bytes[6..bytes.len().min(6 + length)];
    if payload.starts_with(&[0xff, 0x03]) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "PPPoE excludes PPP address/control fields",
        ));
    }
    let ip = pppPayload(payload)?;
    let declaredIpLength = match ip[0] >> 4 {
        4 if ip.len() >= 4 => usize::from(u16::from_be_bytes([ip[2], ip[3]])),
        6 if ip.len() >= 6 => 40 + usize::from(u16::from_be_bytes([ip[4], ip[5]])),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Truncated PPPoE IP header",
            ));
        }
    };
    let protocolLength = payload.len() - ip.len();
    if declaredIpLength > length - protocolLength {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "IP length exceeds PPPoE payload",
        ));
    }
    Ok(ip)
}

#[cfg(test)]
mod pppoeChecks {
    use super::*;
    #[test]
    fn sessionLengthsProtocolsAndHeadersAreValidated() {
        for ipv6 in [false, true] {
            let builder = if ipv6 {
                etherparse::PacketBuilder::ipv6([1; 16], [2; 16], 64).udp(123, 456)
            } else {
                etherparse::PacketBuilder::ipv4([1, 2, 3, 4], [5, 6, 7, 8], 64).udp(123, 456)
            };
            let mut ip = Vec::new();
            builder.write(&mut ip, b"fixture").unwrap();
            let expected = decodePacket(packetFormat::rawIp, &ip).unwrap();
            let mut bytes = vec![0x11, 0, 0, 1];
            bytes.extend_from_slice(&((ip.len() + 2) as u16).to_be_bytes());
            bytes.extend_from_slice(&[0, if ipv6 { 0x57 } else { 0x21 }]);
            bytes.extend_from_slice(&ip);
            assert_eq!(decodePacket(packetFormat::pppoe, &bytes).unwrap(), expected);
            for end in 0..bytes.len() {
                assert!(decodePacket(packetFormat::pppoe, &bytes[..end]).is_err());
            }
            let mut compressed = bytes.clone();
            compressed.remove(6);
            compressed[4..6].copy_from_slice(&((ip.len() + 1) as u16).to_be_bytes());
            assert_eq!(
                decodePacket(packetFormat::pppoe, &compressed).unwrap(),
                expected
            );
            let mut padded = bytes.clone();
            padded.extend_from_slice(&[0xff; 16]);
            assert_eq!(
                decodePacket(packetFormat::pppoe, &padded).unwrap(),
                expected
            );
            for (index, value) in [
                (0, 0x21),
                (0, 0x12),
                (1, 9),
                (3, 0),
                (6, 0xff),
                (7, 0x20),
                (8, 0),
            ] {
                let mut invalid = bytes.clone();
                invalid[index] = value;
                assert!(decodePacket(packetFormat::pppoe, &invalid).is_err());
            }
            for length in [0u16, 1, 2, u16::MAX] {
                let mut invalid = bytes.clone();
                invalid[4..6].copy_from_slice(&length.to_be_bytes());
                assert!(decodePacket(packetFormat::pppoe, &invalid).is_err());
            }
            bytes[2..4].copy_from_slice(&0xffffu16.to_be_bytes());
            assert!(decodePacket(packetFormat::pppoe, &bytes).is_err());
        }
    }
}

#[cfg(test)]
mod wifiChecks {
    use super::*;

    fn ipv4Packet() -> Vec<u8> {
        let mut bytes = Vec::new();
        etherparse::PacketBuilder::ipv4([1, 2, 3, 4], [5, 6, 7, 8], 64)
            .udp(123, 456)
            .write(&mut bytes, b"wifi")
            .unwrap();
        bytes
    }

    fn dataFrame(frameControl: u16, qosControl: Option<u16>) -> Vec<u8> {
        let mut bytes = frameControl.to_le_bytes().to_vec();
        bytes.extend([0; 22]);
        if frameControl & (1 << 8) != 0 && frameControl & (1 << 9) != 0 {
            bytes.extend([0; 6]);
        }
        if let Some(qosControl) = qosControl {
            bytes.extend(qosControl.to_le_bytes());
            if frameControl & (1 << 15) != 0 {
                bytes.extend([0; 4]);
            }
        }
        bytes.extend([0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x00]);
        bytes.extend(ipv4Packet());
        bytes
    }

    #[test]
    fn decodesWifiDataAndRadiotapWithoutRetainingMetadata() {
        let expected = decodePacket(packetFormat::rawIp, &ipv4Packet()).unwrap();
        for frameControl in [0x0008, 0x0388, 0x8388] {
            let frame = dataFrame(frameControl, (frameControl & 0x0080 != 0).then_some(0));
            assert_eq!(
                decodePacket(packetFormat::ieee80211, &frame).unwrap(),
                expected
            );
            let mut radiotap = vec![0, 0, 8, 0, 0, 0, 0, 0];
            radiotap.extend(&frame);
            assert_eq!(
                decodePacket(packetFormat::radiotap, &radiotap).unwrap(),
                expected
            );
        }
        let frame = dataFrame(0x0088, Some(0));
        assert_eq!(
            decodePacket(packetFormat::ieee80211, &frame).unwrap(),
            expected
        );
        let mut radiotap = vec![0, 0, 12, 0, 0, 0, 0, 0x80, 0, 0, 0, 0];
        radiotap.extend(frame);
        assert_eq!(
            decodePacket(packetFormat::radiotap, &radiotap).unwrap(),
            expected
        );
    }

    #[test]
    fn rejectsUnsupportedOrMalformedWifiRecords() {
        let frame = dataFrame(0x0008, None);
        for malformed in [&frame[..23], &frame[..24], &frame[..31]] {
            assert!(decodePacket(packetFormat::ieee80211, malformed).is_err());
        }
        for frameControl in [0x0004, 0x0009, 0x000c, 0x4008, 0x0408, 0x8008, 0x0000] {
            let invalid = dataFrame(frameControl, (frameControl & 0x0080 != 0).then_some(0));
            assert!(decodePacket(packetFormat::ieee80211, &invalid).is_err());
        }
        let mut fragmented = dataFrame(0x0008, None);
        fragmented[22] = 1;
        assert!(decodePacket(packetFormat::ieee80211, &fragmented).is_err());
        let mut amsdu = dataFrame(0x0088, Some(1 << 7));
        assert!(decodePacket(packetFormat::ieee80211, &amsdu).is_err());
        amsdu[26] = 0;
        assert!(decodePacket(packetFormat::ieee80211, &amsdu).is_err());
        for bytes in [
            vec![],
            vec![1, 0, 8, 0, 0, 0, 0, 0],
            vec![0, 0, 7, 0, 0, 0, 0, 0],
            vec![0, 0, 8, 0, 0, 0, 0, 0x80],
            vec![0, 0, 12, 0, 0, 0, 0, 0x80],
        ] {
            assert!(radiotapPayload(&bytes).is_err());
        }
    }
}
