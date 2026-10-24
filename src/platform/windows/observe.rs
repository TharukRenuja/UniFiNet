//! Borrowed Windows ETW event translation; no session creation or callback retention.
#![allow(non_snake_case)]
use crate::{
    observe::traffic::{decodedFlowEvent, flowSample, trafficIdentity},
    system::{addressFamily, socketEndpoint, socketProtocol},
};
use std::{io, net::Ipv4Addr};
#[allow(non_upper_case_globals)]
fn scalar<const size: usize>(
    name: &str,
    read: &mut impl FnMut(&str, &mut [u8]) -> io::Result<()>,
) -> io::Result<[u8; size]> {
    let mut value = [0; size];
    read(name, &mut value)?;
    Ok(value)
}
fn decode(
    sampleIndex: u64,
    isUdp: bool,
    version: u8,
    opcode: u8,
    mut read: impl FnMut(&str, &mut [u8]) -> io::Result<()>,
) -> io::Result<decodedFlowEvent> {
    if !isUdp || version != 2 || !matches!(opcode, 10 | 11) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Unsupported Windows UDP event schema",
        ));
    }
    let processId = u32::from_ne_bytes(scalar("PID", &mut read)?);
    let source = socketEndpoint {
        address: Ipv4Addr::from(scalar::<4>("saddr", &mut read)?).into(),
        port: u16::from_be_bytes(scalar("sport", &mut read)?),
        scopeId: None,
    };
    let destination = socketEndpoint {
        address: Ipv4Addr::from(scalar::<4>("daddr", &mut read)?).into(),
        port: u16::from_be_bytes(scalar("dport", &mut read)?),
        scopeId: None,
    };
    let size = u64::from(u32::from_ne_bytes(scalar("size", &mut read)?));
    let (localEndpoint, remoteEndpoint, sentBytes, receivedBytes) = if opcode == 10 {
        (source, destination, size, 0)
    } else {
        (destination, source, 0, size)
    };
    Ok(decodedFlowEvent {
        byteBasis: "windowsUdpIpV2Size",
        flow: flowSample {
            sampleIndex,
            nativeSocketCookie: None,
            family: addressFamily::ipv4,
            protocol: socketProtocol::udp,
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
/// Copies supported IPv4 UdpIp v2 send/receive metadata into one owned event delta.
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
    use windows_sys::{
        Win32::System::Diagnostics::Etw::{
            PROPERTY_DATA_DESCRIPTOR, TdhGetProperty, TdhGetPropertySize,
        },
        core::GUID,
    };
    let provider = GUID::from_u128(0xbf3a50c5_a9c9_4988_a005_2df0b7c80f80);
    let actual = &event.EventHeader.ProviderId;
    let isUdp = actual.data1 == provider.data1
        && actual.data2 == provider.data2
        && actual.data3 == provider.data3
        && actual.data4 == provider.data4;
    decode(
        sampleIndex,
        isUdp,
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
                    "Windows UDP property size mismatch",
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
            (0xbf3a50c5_a9c9_4988_a005_2df0b7c80f80, 2, 26),
        ] {
            event.EventHeader.ProviderId = GUID::from_u128(provider);
            event.EventHeader.EventDescriptor.Version = version;
            event.EventHeader.EventDescriptor.Opcode = opcode;
            // Only unsupported headers are supplied; no payload is accessed by contract.
            let error = unsafe { decodeWindowsUdpEvent(&event, 0) }.unwrap_err();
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
        let send = decode(7, true, 2, 10, fixture).unwrap();
        let receive = decode(8, true, 2, 11, fixture).unwrap();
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
    fn unsupportedSchemaNeverReadsAndNativeErrorsRemainVisible() {
        for (provider, version, opcode) in [(false, 2, 10), (true, 1, 10), (true, 2, 26)] {
            assert_eq!(
                decode(0, provider, version, opcode, |_, _| panic!(
                    "unexpected read"
                ))
                .unwrap_err()
                .kind(),
                io::ErrorKind::Unsupported
            );
        }
        for failed in ["PID", "saddr", "sport", "daddr", "dport", "size"] {
            let error = decode(0, true, 2, 10, |name, output| {
                if name == failed {
                    Err(io::Error::from_raw_os_error(5))
                } else {
                    fixture(name, output)
                }
            })
            .unwrap_err();
            assert_eq!(error.raw_os_error(), Some(5));
        }
        let zero = decode(0, true, 2, 10, |name, output| {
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
