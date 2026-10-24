//! Borrowed Windows ETW event translation; no session creation or callback retention.
#![allow(non_snake_case)]
use crate::{
    observe::traffic::{decodedFlowEvent, flowSample, trafficIdentity},
    system::{addressFamily, socketEndpoint, socketProtocol},
};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
#[allow(non_upper_case_globals)]
fn scalar<const size: usize>(
    name: &str,
    read: &mut impl FnMut(&str, &mut [u8]) -> io::Result<()>,
) -> io::Result<[u8; size]> {
    let mut value = [0; size];
    read(name, &mut value)?;
    Ok(value)
}
fn address(
    name: &str,
    ipv6: bool,
    read: &mut impl FnMut(&str, &mut [u8]) -> io::Result<()>,
) -> io::Result<IpAddr> {
    if ipv6 {
        Ok(Ipv6Addr::from(scalar::<16>(name, read)?).into())
    } else {
        Ok(Ipv4Addr::from(scalar::<4>(name, read)?).into())
    }
}
fn decode(
    sampleIndex: u64,
    protocol: Option<socketProtocol>,
    version: u8,
    opcode: u8,
    mut read: impl FnMut(&str, &mut [u8]) -> io::Result<()>,
) -> io::Result<decodedFlowEvent> {
    if protocol.is_none() || version != 2 || !matches!(opcode, 10 | 11 | 26 | 27) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Unsupported Windows network event schema",
        ));
    }
    let protocol = protocol.unwrap();
    let ipv6 = matches!(opcode, 26 | 27);
    let processId = u32::from_ne_bytes(scalar("PID", &mut read)?);
    let source = socketEndpoint {
        address: address("saddr", ipv6, &mut read)?,
        port: u16::from_be_bytes(scalar("sport", &mut read)?),
        scopeId: None,
    };
    let destination = socketEndpoint {
        address: address("daddr", ipv6, &mut read)?,
        port: u16::from_be_bytes(scalar("dport", &mut read)?),
        scopeId: None,
    };
    let size = u64::from(u32::from_ne_bytes(scalar("size", &mut read)?));
    let (localEndpoint, remoteEndpoint, sentBytes, receivedBytes) = if matches!(opcode, 10 | 26) {
        (source, destination, size, 0)
    } else {
        (destination, source, 0, size)
    };
    Ok(decodedFlowEvent {
        byteBasis: if protocol == socketProtocol::tcp {
            "windowsTcpIpV2Size"
        } else {
            "windowsUdpIpV2Size"
        },
        flow: flowSample {
            sampleIndex,
            nativeSocketCookie: None,
            family: if ipv6 {
                addressFamily::ipv6
            } else {
                addressFamily::ipv4
            },
            protocol,
            localEndpoint,
            remoteEndpoint,
            sentBytes,
            receivedBytes,
            identity: if processId == 0 {
                trafficIdentity::unknown
            } else {
                trafficIdentity::processIdOnly { processId }
            },
        },
    })
}
/// Copies supported IPv4/IPv6 UdpIp v2 send/receive metadata into one owned event delta.
/// No header-PID fallback, process start, socket cookie, timestamp or payload is synthesized.
/// # Safety
/// For supported schemas, all event pointers must remain valid for TDH reads throughout
/// this call, as in a live callback. Unsupported headers do not inspect payload pointers.
/// No callback-owned memory is retained after return.
#[cfg(windows)]
pub unsafe fn decodeWindowsUdpEvent(
    event: &crate::observe::traffic::nativeWindowsEvent,
    sampleIndex: u64,
) -> io::Result<decodedFlowEvent> {
    unsafe { decodeNative(event, sampleIndex, Some(socketProtocol::udp)) }
}
/// Copies supported TcpIp v2 IPv4/IPv6 send/receive metadata into an owned event delta.
/// Retransmit, copy and connection lifecycle events are rejected; no process start is inferred.
/// # Safety
/// For supported schemas, event pointers must remain valid for TDH reads throughout this call.
/// Unsupported headers do not inspect payload pointers. No event buffers are retained.
#[cfg(windows)]
pub unsafe fn decodeWindowsTcpEvent(
    event: &crate::observe::traffic::nativeWindowsEvent,
    sampleIndex: u64,
) -> io::Result<decodedFlowEvent> {
    unsafe { decodeNative(event, sampleIndex, Some(socketProtocol::tcp)) }
}
/// Translates supported TcpIp or UdpIp v2 transfer events through one native ingress.
/// Protocol-specific entrypoints remain available when callers require a strict protocol.
/// # Safety
/// For supported schemas, event pointers must remain valid throughout TDH reads.
/// Unsupported headers do not inspect payload pointers. No event buffers are retained.
#[cfg(windows)]
pub unsafe fn decodeWindowsFlowEvent(
    event: &crate::observe::traffic::nativeWindowsEvent,
    sampleIndex: u64,
) -> io::Result<decodedFlowEvent> {
    unsafe { decodeNative(event, sampleIndex, None) }
}
#[cfg(windows)]
unsafe fn decodeNative(
    event: &crate::observe::traffic::nativeWindowsEvent,
    sampleIndex: u64,
    expected: Option<socketProtocol>,
) -> io::Result<decodedFlowEvent> {
    use windows_sys::{
        Win32::System::Diagnostics::Etw::{
            PROPERTY_DATA_DESCRIPTOR, TdhGetProperty, TdhGetPropertySize,
        },
        core::GUID,
    };
    let actual = &event.EventHeader.ProviderId;
    let matches = |provider: GUID| {
        actual.data1 == provider.data1
            && actual.data2 == provider.data2
            && actual.data3 == provider.data3
            && actual.data4 == provider.data4
    };
    let protocol = if matches(GUID::from_u128(0x9a280ac0_c8e0_11d1_84e2_00c04fb998a2)) {
        Some(socketProtocol::tcp)
    } else if matches(GUID::from_u128(0xbf3a50c5_a9c9_4988_a005_2df0b7c80f80)) {
        Some(socketProtocol::udp)
    } else {
        None
    };
    let protocol = match expected {
        Some(expected) if protocol != Some(expected) => None,
        _ => protocol,
    };
    decode(
        sampleIndex,
        protocol,
        event.EventHeader.EventDescriptor.Version,
        event.EventHeader.EventDescriptor.Opcode,
        |name, output| {
            let name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
            let property = PROPERTY_DATA_DESCRIPTOR {
                PropertyName: name.as_ptr() as usize as u64,
                ArrayIndex: u32::MAX,
                Reserved: 0,
            };
            let mut size = 0;
            let status =
                unsafe { TdhGetPropertySize(event, 0, std::ptr::null(), 1, &property, &mut size) };
            if status != 0 {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
            if size as usize != output.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Windows network property size mismatch",
                ));
            }
            let status = unsafe {
                TdhGetProperty(
                    event,
                    0,
                    std::ptr::null(),
                    1,
                    &property,
                    size,
                    output.as_mut_ptr(),
                )
            };
            if status != 0 {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
            Ok(())
        },
    )
}
#[cfg(test)]
mod checks {
    use super::*;
    #[cfg(windows)]
    #[test]
    fn nativeEntryRejectsUnsupportedHeadersBeforeProperties() {
        use crate::observe::traffic::nativeWindowsEvent;
        use windows_sys::core::GUID;
        let mut event = nativeWindowsEvent::default();
        for (provider, version, opcode) in [
            (0u128, 2, 10),
            (0xbf3a50c5_a9c9_4988_a005_2df0b7c80f80, 1, 10),
            (0xbf3a50c5_a9c9_4988_a005_2df0b7c80f80, 2, 17),
            (0x9a280ac0_c8e0_11d1_84e2_00c04fb998a2, 2, 14),
        ] {
            event.EventHeader.ProviderId = GUID::from_u128(provider);
            event.EventHeader.EventDescriptor.Version = version;
            event.EventHeader.EventDescriptor.Opcode = opcode;
            // Only unsupported headers are supplied; no payload is accessed by contract.
            let error = unsafe { decodeWindowsUdpEvent(&event, 0) }.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            let error = unsafe { decodeWindowsFlowEvent(&event, 0) }.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        }
    }
    fn fixture(name: &str, output: &mut [u8]) -> io::Result<()> {
        let value = match name {
            "PID" => 456789u32.to_ne_bytes().to_vec(),
            "saddr" => vec![192, 0, 2, 1],
            "daddr" => vec![198, 51, 100, 2],
            "sport" => 12345u16.to_be_bytes().to_vec(),
            "dport" => 53u16.to_be_bytes().to_vec(),
            "size" => 29u32.to_ne_bytes().to_vec(),
            _ => panic!("unexpected field"),
        };
        assert_eq!(output.len(), value.len());
        output.copy_from_slice(&value);
        Ok(())
    }
    #[test]
    fn eventDirectionsAndNativeBasisRemainExplicit() {
        let send = decode(7, Some(socketProtocol::udp), 2, 10, fixture).unwrap();
        let receive = decode(8, Some(socketProtocol::udp), 2, 11, fixture).unwrap();
        assert_eq!(send.flow.localEndpoint, receive.flow.remoteEndpoint);
        assert_eq!(send.flow.remoteEndpoint, receive.flow.localEndpoint);
        assert_eq!(send.flow.localEndpoint.address.to_string(), "192.0.2.1");
        assert_eq!(
            (send.flow.localEndpoint.port, send.flow.remoteEndpoint.port),
            (12345, 53)
        );
        assert_eq!((send.flow.sentBytes, send.flow.receivedBytes), (29, 0));
        assert_eq!(
            (receive.flow.sentBytes, receive.flow.receivedBytes),
            (0, 29)
        );
        assert_eq!(send.flow.sampleIndex, 7);
        assert_eq!(send.flow.nativeSocketCookie, None);
        assert_eq!(send.byteBasis, "windowsUdpIpV2Size");
        assert_eq!(
            send.flow.identity,
            trafficIdentity::processIdOnly { processId: 456789 }
        );
        assert!(!format!("{send:?}").contains("456789"));
    }
    #[test]
    fn ipv6AddressesKeepFamilyDirectionAndUnknownScope() {
        let source: Ipv6Addr = "fe80::1234".parse().unwrap();
        let destination: Ipv6Addr = "::ffff:198.51.100.2".parse().unwrap();
        let read = |name: &str, output: &mut [u8]| {
            match name {
                "saddr" => output.copy_from_slice(&source.octets()),
                "daddr" => output.copy_from_slice(&destination.octets()),
                _ => return fixture(name, output),
            }
            Ok(())
        };
        let send = decode(9, Some(socketProtocol::udp), 2, 26, read).unwrap();
        let receive = decode(10, Some(socketProtocol::udp), 2, 27, read).unwrap();
        assert_eq!(send.flow.family, addressFamily::ipv6);
        assert_eq!(send.flow.localEndpoint.address, IpAddr::V6(source));
        assert_eq!(send.flow.remoteEndpoint.address, IpAddr::V6(destination));
        assert_eq!(send.flow.localEndpoint, receive.flow.remoteEndpoint);
        assert_eq!(send.flow.remoteEndpoint, receive.flow.localEndpoint);
        assert_eq!(send.flow.localEndpoint.scopeId, None);
        assert_eq!((send.flow.sentBytes, receive.flow.receivedBytes), (29, 29));
        assert_eq!((send.flow.receivedBytes, receive.flow.sentBytes), (0, 0));
        assert_eq!(receive.byteBasis, "windowsUdpIpV2Size");
        assert!(!format!("{send:?}").contains("fe80"));
    }
    #[test]
    fn tcpOnlyDecodesTransferEventsWithItsOwnBasis() {
        for opcode in [10, 11, 26, 27] {
            let record = decode(1, Some(socketProtocol::tcp), 2, opcode, |name, output| {
                if output.len() == 16 && matches!(name, "saddr" | "daddr") {
                    let address: Ipv6Addr = if name == "saddr" {
                        "2001:db8::1"
                    } else {
                        "2001:db8::2"
                    }
                    .parse()
                    .unwrap();
                    output.copy_from_slice(&address.octets());
                    Ok(())
                } else {
                    fixture(name, output)
                }
            })
            .unwrap();
            assert_eq!(record.flow.protocol, socketProtocol::tcp);
            assert_eq!(record.byteBasis, "windowsTcpIpV2Size");
            let sending = matches!(opcode, 10 | 26);
            assert_eq!(
                (record.flow.sentBytes, record.flow.receivedBytes),
                if sending { (29, 0) } else { (0, 29) }
            );
            assert_eq!(
                record.flow.family,
                if opcode >= 26 {
                    addressFamily::ipv6
                } else {
                    addressFamily::ipv4
                }
            );
        }
        for opcode in [12, 13, 14, 15, 16, 18, 28, 29, 30, 31, 32, 34] {
            assert_eq!(
                decode(0, Some(socketProtocol::tcp), 2, opcode, |_, _| panic!(
                    "unexpected read"
                ))
                .unwrap_err()
                .kind(),
                io::ErrorKind::Unsupported
            );
        }
    }
    #[test]
    fn unsupportedSchemaNeverReadsAndNativeErrorsRemainVisible() {
        for (provider, version, opcode) in [(false, 2u8, 10u8), (true, 1, 10), (true, 2, 17)] {
            assert_eq!(
                decode(
                    0,
                    provider.then_some(socketProtocol::udp),
                    version,
                    opcode,
                    |_, _| panic!("unexpected read")
                )
                .unwrap_err()
                .kind(),
                io::ErrorKind::Unsupported
            );
        }
        for failed in ["PID", "saddr", "sport", "daddr", "dport", "size"] {
            let error = decode(0, Some(socketProtocol::udp), 2, 10, |name, output| {
                if name == failed {
                    Err(io::Error::from_raw_os_error(5))
                } else {
                    fixture(name, output)
                }
            })
            .unwrap_err();
            assert_eq!(error.raw_os_error(), Some(5));
        }
        let zero = decode(0, Some(socketProtocol::udp), 2, 10, |name, output| {
            if matches!(name, "PID" | "size") {
                output.fill(0);
                Ok(())
            } else {
                fixture(name, output)
            }
        })
        .unwrap();
        assert_eq!(zero.flow.identity, trafficIdentity::unknown);
        assert_eq!(zero.flow.sentBytes, 0);
    }
}
