//! Public proc_info.h socket_fdinfo ABI; only selected non-opaque fields leave the adapter.
#![allow(non_snake_case, non_camel_case_types)]
use crate::system::sockets::{
    addressFamily, associationBasis, processAssociation, processSocketDetails, socketEndpoint,
    socketProtocol, socketRecord, tcpState,
};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
// These C-layout mirrors retain the full union size through its largest (Unix socket) member.
// No pointer-sized kernel handles or union padding are exposed in the public result.
#[repr(C)]
#[derive(Clone, Copy)]
struct fileInfo {
    flags: u32,
    status: u32,
    offset: i64,
    kind: i32,
    guardFlags: u32,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct fileStat {
    device: u32,
    mode: u16,
    links: u16,
    inode: u64,
    uid: u32,
    gid: u32,
    accessSeconds: i64,
    accessNanos: i64,
    modifiedSeconds: i64,
    modifiedNanos: i64,
    changedSeconds: i64,
    changedNanos: i64,
    birthSeconds: i64,
    birthNanos: i64,
    size: i64,
    blocks: i64,
    blockSize: i32,
    flags: u32,
    generation: u32,
    specialDevice: u32,
    spare: [i64; 2],
}
#[repr(C)]
#[derive(Clone, Copy)]
struct socketBuffer {
    count: u32,
    highWater: u32,
    memoryCount: u32,
    memoryMax: u32,
    lowWater: u32,
    flags: i16,
    timeout: i16,
}
#[repr(C)]
#[derive(Clone, Copy)]
union ipAddress {
    bytes: [u8; 16],
    words: [u32; 4],
}
#[repr(C)]
#[derive(Clone, Copy)]
struct ip6Info {
    hopLimit: u8,
    checksum: i32,
    interfaceIndex: u16,
    hops: i16,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct ipInfo {
    foreignPort: i32,
    localPort: i32,
    generation: u64,
    flags: u32,
    flow: u32,
    versions: u8,
    ttl: u8,
    reserved: u32,
    foreignAddress: ipAddress,
    localAddress: ipAddress,
    tos: u8,
    ipv6: ip6Info,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct tcpInfo {
    ip: ipInfo,
    state: i32,
    timers: [i32; 4],
    mss: i32,
    flags: u32,
    reserved: u32,
    opaque: u64,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct unixInfo {
    opaqueSocket: u64,
    opaquePcb: u64,
    address: [u8; 255],
    peer: [u8; 255],
}
#[repr(C)]
#[derive(Clone, Copy)]
union protocolInfo {
    ip: ipInfo,
    tcp: tcpInfo,
    unix: unixInfo,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct socketInfo {
    stat: fileStat,
    opaqueSocket: u64,
    opaquePcb: u64,
    kind: i32,
    protocol: i32,
    family: i32,
    options: i16,
    linger: i16,
    state: i16,
    queueLength: i16,
    incompleteLength: i16,
    queueLimit: i16,
    timeout: i16,
    error: u16,
    outOfBand: u32,
    received: socketBuffer,
    sent: socketBuffer,
    infoKind: i32,
    reserved: u32,
    info: protocolInfo,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct socketFdInfo {
    file: fileInfo,
    socket: socketInfo,
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "Native descriptor is not a supported IP TCP/UDP socket",
    )
}
fn port(value: i32) -> io::Result<u16> {
    u16::try_from(value)
        .map(u16::from_be)
        .map_err(|_| invalid("Invalid native socket port"))
}
fn state(value: u32) -> tcpState {
    match value {
        0 => tcpState::closed,
        1 => tcpState::listening,
        2 => tcpState::synSent,
        3 => tcpState::synReceived,
        4 => tcpState::established,
        5 => tcpState::closeWait,
        6 => tcpState::finWait1,
        7 => tcpState::closing,
        8 => tcpState::lastAck,
        9 => tcpState::finWait2,
        10 => tcpState::timeWait,
        _ => tcpState::unknown,
    }
}
fn scoped(bytes: &[u8; 16]) -> bool {
    (bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80)
        || (bytes[0] == 0xff && [1, 2].contains(&(bytes[1] & 0xf)))
}
fn needsScopeMode(native: &socketFdInfo) -> bool {
    if native.socket.family != 30 || ![1, 2].contains(&native.socket.infoKind) {
        return false;
    }
    let ip = unsafe { native.socket.info.ip };
    ip.versions & 2 != 0
        && (scoped(&unsafe { ip.localAddress.bytes })
            || scoped(&unsafe { ip.foreignAddress.bytes }))
}
fn translate(
    processId: u32,
    descriptor: u32,
    native: &socketFdInfo,
    embeddedScopes: Option<bool>,
) -> io::Result<processSocketDetails> {
    if native.file.kind != 2 {
        return Err(unsupported());
    }
    let socket = &native.socket;
    if ![2, 30].contains(&socket.family) {
        return Err(unsupported());
    }
    let (protocol, ip, nativeState) = match (socket.kind, socket.protocol, socket.infoKind) {
        (1, 6, 2) => {
            let tcp = unsafe { socket.info.tcp };
            (
                socketProtocol::tcp,
                tcp.ip,
                Some(u32::try_from(tcp.state).map_err(|_| invalid("Negative native TCP state"))?),
            )
        }
        (2, 17, 1) => (socketProtocol::udp, unsafe { socket.info.ip }, None),
        _ => return Err(unsupported()),
    };
    let family = if socket.family == 2 {
        if ip.versions & 1 == 0 {
            return Err(invalid("IPv4 socket lacks native IPv4 address flag"));
        }
        addressFamily::ipv4
    } else if ip.versions & 2 != 0 {
        addressFamily::ipv6
    } else if ip.versions & 1 != 0 {
        addressFamily::ipv4
    } else {
        return Err(invalid("IPv6 socket lacks a native IP address flag"));
    };
    let endpoint = |value: ipAddress, rawPort: i32| -> io::Result<socketEndpoint> {
        let mut bytes = unsafe { value.bytes };
        let mut scopeId = None;
        let address = match family {
            addressFamily::ipv4 => {
                IpAddr::V4(Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]))
            }
            addressFamily::ipv6 => {
                if scoped(&bytes) {
                    let embedded = embeddedScopes.ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::Unsupported,
                            "Native IPv6 scope representation is unknown",
                        )
                    })?;
                    if embedded {
                        let zone = u16::from_be_bytes([bytes[2], bytes[3]]);
                        bytes[2] = 0;
                        bytes[3] = 0;
                        scopeId = (zone != 0).then_some(u32::from(zone));
                    }
                }
                IpAddr::V6(Ipv6Addr::from(bytes))
            }
        };
        Ok(socketEndpoint {
            address,
            port: port(rawPort)?,
            scopeId,
        })
    };
    let localEndpoint = endpoint(ip.localAddress, ip.localPort)?;
    let remote = endpoint(ip.foreignAddress, ip.foreignPort)?;
    let remoteEndpoint = (!(remote.address.is_unspecified() && remote.port == 0)).then_some(remote);
    Ok(processSocketDetails {
        provider: "macosProcSocket",
        processId,
        descriptor,
        family,
        protocol,
        nativeFamily: socket.family as u32,
        record: socketRecord {
            processAssociations: Some(vec![processAssociation {
                processId,
                basis: associationBasis::nativeProcessDescriptor,
            }]),
            localEndpoint,
            remoteEndpoint,
            tcpState: nativeState.map(state),
            nativeState,
            interfaceIndex: None,
            nativeCookie: None,
            nativeInode: None,
            nativeUid: None,
        },
    })
}
#[cfg(target_os = "macos")]
fn readSocket(processId: u32, descriptor: u32) -> io::Result<socketFdInfo> {
    let mut info = std::mem::MaybeUninit::<socketFdInfo>::zeroed();
    let size = std::mem::size_of::<socketFdInfo>() as i32;
    unsafe {
        *libc::__error() = 0;
    }
    let bytes = unsafe {
        libc::proc_pidfdinfo(
            processId as i32,
            descriptor as i32,
            3,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if bytes <= 0 {
        let error = io::Error::last_os_error();
        return Err(if error.raw_os_error() == Some(0) {
            invalid("Socket information unavailable without a native error")
        } else {
            error
        });
    }
    if bytes != size {
        return Err(invalid("Incomplete native socket information"));
    }
    Ok(unsafe { info.assume_init() })
}
#[cfg(target_os = "macos")]
fn scopeMode() -> io::Result<bool> {
    let mut value = 0i32;
    let mut size = std::mem::size_of::<i32>();
    if unsafe {
        libc::sysctlbyname(
            c"net.inet6.ip6.in6_embedded_scope".as_ptr(),
            (&mut value as *mut i32).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if size != std::mem::size_of::<i32>() || ![0, 1].contains(&value) {
        return Err(invalid("Invalid native IPv6 scope mode"));
    }
    Ok(value == 1)
}
#[cfg(target_os = "macos")]
pub(crate) fn getProcessSocket(
    processId: u32,
    descriptor: u32,
    deadline: std::time::Instant,
) -> io::Result<processSocketDetails> {
    use crate::system::sockets::remaining;
    remaining(deadline)?;
    let mut info = readSocket(processId, descriptor)?;
    remaining(deadline)?;
    let embeddedScopes = if needsScopeMode(&info) {
        let before = scopeMode()?;
        remaining(deadline)?;
        info = readSocket(processId, descriptor)?;
        remaining(deadline)?;
        if scopeMode()? != before {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Native IPv6 scope mode changed during query",
            ));
        }
        Some(before)
    } else {
        None
    };
    let result = translate(processId, descriptor, &info, embeddedScopes)?;
    remaining(deadline)?;
    Ok(result)
}
#[cfg(test)]
mod checks {
    use super::*;
    fn fixture(tcp: bool, ipv6: bool) -> socketFdInfo {
        let mut info: socketFdInfo = unsafe { std::mem::zeroed() };
        info.file.kind = 2;
        info.socket.kind = if tcp { 1 } else { 2 };
        info.socket.protocol = if tcp { 6 } else { 17 };
        info.socket.family = if ipv6 { 30 } else { 2 };
        info.socket.infoKind = if tcp { 2 } else { 1 };
        let ip = ipInfo {
            localPort: 443u16.to_be() as i32,
            foreignPort: 1234u16.to_be() as i32,
            versions: if ipv6 { 2 } else { 1 },
            localAddress: ipAddress {
                bytes: if ipv6 {
                    Ipv6Addr::LOCALHOST.octets()
                } else {
                    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 127, 0, 0, 1]
                },
            },
            foreignAddress: ipAddress {
                bytes: if ipv6 {
                    "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets()
                } else {
                    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 1]
                },
            },
            ..unsafe { std::mem::zeroed() }
        };
        if tcp {
            info.socket.info.tcp = tcpInfo {
                ip,
                state: 4,
                ..unsafe { std::mem::zeroed() }
            };
        } else {
            info.socket.info.ip = ip;
        }
        info
    }
    #[test]
    fn layoutMatchesReviewedPublicAbi() {
        assert_eq!(std::mem::size_of::<fileInfo>(), 24);
        assert_eq!(std::mem::size_of::<fileStat>(), 136);
        assert_eq!(std::mem::size_of::<ipInfo>(), 80);
        assert_eq!(std::mem::size_of::<tcpInfo>(), 120);
        assert_eq!(std::mem::size_of::<protocolInfo>(), 528);
        assert_eq!(std::mem::size_of::<socketFdInfo>(), 792);
        assert_eq!(std::mem::offset_of!(socketFdInfo, socket), 24);
        assert_eq!(std::mem::offset_of!(socketInfo, info), 240);
    }
    #[test]
    fn exactEndpointsAndTcpStateAreTranslated() {
        for tcp in [false, true] {
            for ipv6 in [false, true] {
                let info = fixture(tcp, ipv6);
                let record = translate(42, 7, &info, None).unwrap();
                assert_eq!(record.processId, 42);
                assert_eq!(record.descriptor, 7);
                assert_eq!(record.record.localEndpoint.port, 443);
                assert_eq!(record.record.remoteEndpoint.as_ref().unwrap().port, 1234);
                assert_eq!(
                    record.record.localEndpoint.address.to_string(),
                    if ipv6 { "::1" } else { "127.0.0.1" }
                );
                assert_eq!(
                    record
                        .record
                        .remoteEndpoint
                        .as_ref()
                        .unwrap()
                        .address
                        .to_string(),
                    if ipv6 { "2001:db8::1" } else { "192.0.2.1" }
                );
                assert_eq!(
                    record.record.tcpState,
                    if tcp {
                        Some(tcpState::established)
                    } else {
                        None
                    }
                );
                assert!(record.record.nativeCookie.is_none());
                assert!(record.record.nativeInode.is_none());
            }
        }
    }
    #[test]
    fn ipv6ScopeDecodingRequiresKnownNativeMode() {
        for address in ["fe80:7::1", "ff02:7::1", "ff01:7::1"] {
            let mut info = fixture(false, true);
            let mut ip = unsafe { info.socket.info.ip };
            ip.localAddress = ipAddress {
                bytes: address.parse::<Ipv6Addr>().unwrap().octets(),
            };
            info.socket.info.ip = ip;
            assert!(needsScopeMode(&info));
            assert!(translate(42, 7, &info, None).is_err());
            let embedded = translate(42, 7, &info, Some(true)).unwrap();
            assert_eq!(embedded.record.localEndpoint.scopeId, Some(7));
            let mut expected = address.parse::<Ipv6Addr>().unwrap().octets();
            expected[2] = 0;
            expected[3] = 0;
            assert_eq!(
                embedded.record.localEndpoint.address,
                IpAddr::V6(Ipv6Addr::from(expected))
            );
            let plain = translate(42, 7, &info, Some(false)).unwrap();
            assert_eq!(plain.record.localEndpoint.scopeId, None);
            assert_eq!(plain.record.localEndpoint.address.to_string(), address);
        }
    }
    #[test]
    fn nativeDiscriminatorsAndMappedAddressFamiliesStayExplicit() {
        let mut info = fixture(true, false);
        info.socket.family = 30;
        let mapped = translate(42, 7, &info, None).unwrap();
        assert_eq!(mapped.family, addressFamily::ipv4);
        assert_eq!(mapped.nativeFamily, 30);
        let mut tcp = unsafe { info.socket.info.tcp };
        tcp.state = 999;
        info.socket.info.tcp = tcp;
        assert_eq!(
            translate(42, 7, &info, None).unwrap().record.tcpState,
            Some(tcpState::unknown)
        );
        tcp.state = -1;
        info.socket.info.tcp = tcp;
        assert!(translate(42, 7, &info, None).is_err());
        tcp.state = 4;
        tcp.ip.versions = 0;
        info.socket.info.tcp = tcp;
        assert!(translate(42, 7, &info, None).is_err());
        info.socket.protocol = 17;
        assert_eq!(
            translate(42, 7, &info, None).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }
    #[test]
    fn absentPeerAndUnsupportedDescriptorsStayExplicit() {
        let mut info = fixture(false, false);
        let mut ip = unsafe { info.socket.info.ip };
        ip.foreignAddress = ipAddress { bytes: [0; 16] };
        ip.foreignPort = 0;
        info.socket.info.ip = ip;
        assert!(
            translate(42, 7, &info, None)
                .unwrap()
                .record
                .remoteEndpoint
                .is_none()
        );
        ip.localPort = -1;
        info.socket.info.ip = ip;
        assert!(translate(42, 7, &info, None).is_err());
        info.socket.family = 1;
        assert_eq!(
            translate(42, 7, &info, None).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }
}
