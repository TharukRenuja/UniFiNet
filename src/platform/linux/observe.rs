//! Owned libbpf host for the embedded, build-time-compiled kernel asset.
#![allow(non_snake_case, non_camel_case_types)]
use crate::observe::traffic::{peerOperation, requestedPeerSample, requestedPeerSnapshot};
use crate::observe::{
    measurement::{counterSample, measurementContext},
    traffic::{flowSample, flowSnapshot, observationLosses, trafficIdentity, trafficSnapshot},
};
use libbpf_rs::{Link, MapCore, MapFlags, MapType, Object, ObjectBuilder};
use std::{
    ffi::OsStr,
    fs::File,
    io,
    os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
};
#[allow(non_upper_case_globals)]
const asset: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/observe.bpf.o"));
pub(super) fn nativeError(error: libbpf_rs::Error) -> io::Error {
    use libbpf_rs::ErrorKind;
    let kind = match error.kind() {
        ErrorKind::NotFound => io::ErrorKind::NotFound,
        ErrorKind::PermissionDenied => io::ErrorKind::PermissionDenied,
        ErrorKind::AlreadyExists => io::ErrorKind::AlreadyExists,
        ErrorKind::WouldBlock => io::ErrorKind::WouldBlock,
        ErrorKind::InvalidInput => io::ErrorKind::InvalidInput,
        ErrorKind::InvalidData => io::ErrorKind::InvalidData,
        ErrorKind::TimedOut => io::ErrorKind::TimedOut,
        ErrorKind::WriteZero => io::ErrorKind::WriteZero,
        ErrorKind::Interrupted => io::ErrorKind::Interrupted,
        ErrorKind::Unsupported => io::ErrorKind::Unsupported,
        ErrorKind::UnexpectedEof => io::ErrorKind::UnexpectedEof,
        ErrorKind::OutOfMemory => io::ErrorKind::OutOfMemory,
        _ => io::ErrorKind::Other,
    };
    // Bindings expose classification and source but not the original numeric errno.
    io::Error::new(kind, error)
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
pub(crate) struct session {
    cgroupLinks: Vec<OwnedFd>,
    tracingLinks: Vec<Link>,
    object: Object,
}
pub(super) fn validateScope(scope: &File) -> io::Result<()> {
    let mut status: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(scope.as_raw_fd(), &mut status) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if status.f_type != libc::CGROUP2_SUPER_MAGIC || !scope.metadata()?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Observation scope must be a cgroup v2 directory",
        ));
    }
    Ok(())
}
fn openAsset() -> io::Result<libbpf_rs::OpenObject> {
    let object = ObjectBuilder::default()
        .open_memory(asset)
        .map_err(nativeError)?;
    let programs = [
        "connectIpv4",
        "connectIpv6",
        "sendIpv4",
        "sendIpv6",
        "observeSend",
        "observeReceive",
        "countSent",
        "countReceived",
    ];
    let found = object
        .progs()
        .map(|program| program.name().to_owned())
        .collect::<Vec<_>>();
    if found.len() != 8
        || programs
            .iter()
            .any(|name| !found.iter().any(|value| value == OsStr::new(name)))
    {
        return Err(invalid(
            "Embedded observation programs do not match contract",
        ));
    }
    let expected = [
        ("socketCounts", 8, 24, 16384, MapType::LruHash),
        ("socketOwners", 8, 16, 16384, MapType::LruHash),
        ("missedUpdates", 4, 8, 2, MapType::Array),
        ("missedPeers", 4, 8, 1, MapType::Array),
        ("tupleLoss", 4, 8, 2, MapType::Array),
        ("requestedPeers", 40, 8, 16384, MapType::LruHash),
        ("observedTuples", 56, 16, 16384, MapType::LruHash),
    ];
    for (name, key, value, count, kind) in expected {
        let map = object
            .maps()
            .find(|map| map.name() == OsStr::new(name))
            .ok_or_else(|| invalid("Embedded observation map missing"))?;
        if map.key_size() != key
            || map.value_size() != value
            || map.max_entries() != count
            || map.map_type() != kind
        {
            return Err(invalid("Embedded observation map schema mismatch"));
        }
    }
    Ok(object)
}
pub(crate) fn open(scope: &File) -> io::Result<session> {
    validateScope(scope)?;
    let scope = scope.try_clone()?;
    let object = openAsset()?.load().map_err(nativeError)?;
    let mut cgroupLinks = Vec::new();
    let mut tracingLinks = Vec::new();
    for program in object.progs_mut() {
        let name = program.name();
        if name == OsStr::new("observeSend") || name == OsStr::new("observeReceive") {
            tracingLinks.push(program.attach().map_err(nativeError)?);
        } else {
            // Require kernel-owned BPF links; never fall back to persistent legacy cgroup attachment.
            let fd = unsafe {
                libbpf_rs::libbpf_sys::bpf_link_create(
                    program.as_fd().as_raw_fd(),
                    scope.as_raw_fd(),
                    program.attach_type() as u32,
                    std::ptr::null(),
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            cgroupLinks.push(unsafe { OwnedFd::from_raw_fd(fd) });
        }
    }
    Ok(session {
        cgroupLinks,
        tracingLinks,
        object,
    })
}
impl Drop for session {
    fn drop(&mut self) {
        self.cgroupLinks.clear();
        self.tracingLinks.clear();
    }
}

fn number(bytes: &[u8]) -> io::Result<u64> {
    Ok(u64::from_ne_bytes(
        bytes
            .try_into()
            .map_err(|_| invalid("Native counter length mismatch"))?,
    ))
}
fn sample(
    index: u64,
    cookie: u64,
    counts: &[u8],
    owner: Option<&[u8]>,
) -> io::Result<counterSample> {
    if counts.len() != 24 || owner.is_some_and(|owner| owner.len() != 16) {
        return Err(invalid("Native observation value length mismatch"));
    }
    let counterPid = u32::from_ne_bytes(counts[16..20].try_into().unwrap());
    let (pid, started, identity) = match identity(Some(counterPid), owner)? {
        trafficIdentity::unknown => (0, 0, "unknown"),
        trafficIdentity::shared => (0, 0, "shared"),
        trafficIdentity::processIdOnly { .. } => {
            return Err(invalid(
                "PID-only evidence cannot form a Linux accounting sample",
            ));
        }
        trafficIdentity::operation {
            processId,
            processStart,
        } => (processId, processStart, "observed"),
    };
    let result = counterSample {
        sampleIndex: index,
        socketCookie: cookie,
        ownerPid: pid,
        processStartedNs: started,
        identityState: identity.into(),
        sentBytes: number(&counts[..8])?,
        receivedBytes: number(&counts[8..16])?,
        monotonicNs: None,
        observedAt: None,
    };
    result
        .validate()
        .map_err(|_| invalid("Native observation sample invalid"))?;
    Ok(result)
}
fn identity(counterPid: Option<u32>, owner: Option<&[u8]>) -> io::Result<trafficIdentity> {
    let Some(owner) = owner else {
        return Ok(if counterPid == Some(u32::MAX) {
            trafficIdentity::shared
        } else {
            trafficIdentity::unknown
        });
    };
    if owner.len() != 16 {
        return Err(invalid("Native owner evidence length mismatch"));
    }
    let pid = u32::from_ne_bytes(owner[8..12].try_into().unwrap());
    let shared = u32::from_ne_bytes(owner[12..16].try_into().unwrap());
    if shared > 1 {
        return Err(invalid("Native sharing flag invalid"));
    }
    if shared != 0
        || counterPid == Some(u32::MAX)
        || counterPid.is_some_and(|value| value != 0 && value != pid)
    {
        return Ok(trafficIdentity::shared);
    }
    let started = number(&owner[..8])?;
    if counterPid.is_none() || pid == 0 || started == 0 {
        return Ok(trafficIdentity::unknown);
    }
    Ok(trafficIdentity::operation {
        processId: pid,
        processStart: started,
    })
}
fn nativeAddress(
    family: u32,
    bytes: &[u8],
) -> io::Result<(crate::system::addressFamily, std::net::IpAddr)> {
    use crate::system::addressFamily;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    if bytes.len() != 16 {
        return Err(invalid("Native observation address length mismatch"));
    }
    match family {
        2 => {
            if bytes[4..] != [0; 12] {
                return Err(invalid("Native IPv4 address padding is nonzero"));
            }
            Ok((
                addressFamily::ipv4,
                IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[..4]).unwrap())),
            ))
        }
        10 => Ok((
            addressFamily::ipv6,
            IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).unwrap())),
        )),
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Native observation family is unsupported",
        )),
    }
}
fn requestedPeer(index: u64, key: &[u8], value: &[u8]) -> io::Result<requestedPeerSample> {
    use crate::system::socketProtocol;
    if key.len() != 40 || value.len() != 8 {
        return Err(invalid("Native requested-peer key/value length mismatch"));
    }
    let cookie = number(&key[..8])?;
    if cookie == 0 {
        return Err(invalid("Native requested-peer cookie is zero"));
    }
    let (family, address) = nativeAddress(
        u32::from_ne_bytes(key[24..28].try_into().unwrap()),
        &key[8..24],
    )?;
    let protocolNumber = u32::from_ne_bytes(key[28..32].try_into().unwrap());
    let protocol = match protocolNumber {
        6 => Some(socketProtocol::tcp),
        17 => Some(socketProtocol::udp),
        _ => None,
    };
    let nativePort = u16::try_from(u32::from_ne_bytes(key[32..36].try_into().unwrap()))
        .map_err(|_| invalid("Native requested port exceeds 16-bit representation"))?;
    let operation = match u32::from_ne_bytes(key[36..40].try_into().unwrap()) {
        1 => peerOperation::connectAttempt,
        2 => peerOperation::sendRequest,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Native request operation is unsupported",
            ));
        }
    };
    Ok(requestedPeerSample {
        sampleIndex: index,
        nativeSocketCookie: Some(cookie),
        family,
        protocol,
        nativeProtocol: Some(protocolNumber),
        destinationAddress: address,
        destinationPort: protocol.map(|_| u16::from_be(nativePort)),
        scopeId: None,
        operation,
        requestCount: number(value)?,
    })
}

fn flow(
    index: u64,
    key: &[u8],
    counts: &[u8],
    socket: Option<&[u8]>,
    owner: Option<&[u8]>,
) -> io::Result<flowSample> {
    use crate::system::{socketEndpoint, socketProtocol};
    if key.len() != 56
        || counts.len() != 16
        || socket.is_some_and(|value| value.len() != 24)
        || owner.is_some_and(|value| value.len() != 16)
    {
        return Err(invalid("Native flow key/value length mismatch"));
    }
    let cookie = number(&key[..8])?;
    if cookie == 0 || key[52..56] != [0; 4] {
        return Err(invalid("Native flow cookie/padding invalid"));
    }
    let nativeFamily = u32::from_ne_bytes(key[40..44].try_into().unwrap());
    let (family, local) = nativeAddress(nativeFamily, &key[8..24])?;
    let (_, remote) = nativeAddress(nativeFamily, &key[24..40])?;
    let protocol = match u32::from_ne_bytes(key[44..48].try_into().unwrap()) {
        6 => socketProtocol::tcp,
        17 => socketProtocol::udp,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Native flow protocol is unsupported",
            ));
        }
    };
    let counterPid = socket.map(|value| u32::from_ne_bytes(value[16..20].try_into().unwrap()));
    Ok(flowSample {
        sampleIndex: index,
        nativeSocketCookie: Some(cookie),
        family,
        protocol,
        localEndpoint: socketEndpoint {
            address: local,
            port: u16::from_be_bytes(key[48..50].try_into().unwrap()),
            scopeId: None,
        },
        remoteEndpoint: socketEndpoint {
            address: remote,
            port: u16::from_be_bytes(key[50..52].try_into().unwrap()),
            scopeId: None,
        },
        sentBytes: number(&counts[..8])?,
        receivedBytes: number(&counts[8..])?,
        identity: identity(counterPid, owner)?,
    })
}

#[allow(non_upper_case_globals)]
pub(super) fn nextKey<const keySize: usize>(
    fd: i32,
    previous: Option<&[u8; keySize]>,
) -> io::Result<Option<[u8; keySize]>> {
    let mut next = [0; keySize];
    // The high-level key iterator hides native errors as end-of-map.
    let status = unsafe {
        libbpf_rs::libbpf_sys::bpf_map_get_next_key(
            fd,
            previous.map_or(std::ptr::null(), |value| value.as_ptr().cast()),
            next.as_mut_ptr().cast(),
        )
    };
    if status == 0 {
        return Ok(Some(next));
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ENOENT) {
        Ok(None)
    } else {
        Err(error)
    }
}

impl session {
    fn map(&self, name: &str) -> io::Result<libbpf_rs::Map<'_>> {
        self.object
            .maps()
            .find(|map| map.name() == OsStr::new(name))
            .ok_or_else(|| invalid("Loaded observation map missing"))
    }
    fn loss(&self, name: &str, key: u32) -> io::Result<u64> {
        let value = self
            .map(name)?
            .lookup(&key.to_ne_bytes(), MapFlags::ANY)
            .map_err(nativeError)?
            .ok_or_else(|| invalid("Observation loss counter missing"))?;
        number(&value)
    }
    pub(crate) fn losses(&self) -> io::Result<observationLosses> {
        Ok(observationLosses {
            missedCounterUpdates: self.loss("missedUpdates", 0)?,
            missedOwners: self.loss("missedUpdates", 1)?,
            missedPeers: self.loss("missedPeers", 0)?,
            unsupportedTuples: self.loss("tupleLoss", 0)?,
            missedTuples: self.loss("tupleLoss", 1)?,
        })
    }
    pub(crate) fn readRequestedPeers(
        &self,
        index: u64,
        limit: usize,
    ) -> io::Result<requestedPeerSnapshot> {
        let peers = self.map("requestedPeers")?;
        let mut previous: Option<[u8; 40]> = None;
        let mut records = Vec::new();
        let mut truncated = false;
        for _ in 0..=limit {
            let Some(key) = nextKey(peers.as_fd().as_raw_fd(), previous.as_ref())? else {
                break;
            };
            if records.len() == limit {
                truncated = true;
                break;
            }
            let value = peers
                .lookup(&key, MapFlags::ANY)
                .map_err(nativeError)?
                .ok_or_else(|| invalid("Native request counter disappeared"))?;
            records.push(requestedPeer(index, &key, &value)?);
            previous = Some(key);
        }
        Ok(requestedPeerSnapshot {
            provider: "linuxCgroupRequestedPeers",
            records,
            losses: self.losses()?,
            truncated,
        })
    }
    pub(crate) fn readFlows(&self, index: u64, limit: usize) -> io::Result<flowSnapshot> {
        let tuples = self.map("observedTuples")?;
        let sockets = self.map("socketCounts")?;
        let owners = self.map("socketOwners")?;
        let mut previous: Option<[u8; 56]> = None;
        let mut records = Vec::new();
        let mut truncated = false;
        for _ in 0..=limit {
            let Some(key) = nextKey(tuples.as_fd().as_raw_fd(), previous.as_ref())? else {
                break;
            };
            if records.len() == limit {
                truncated = true;
                break;
            }
            let counts = tuples
                .lookup(&key, MapFlags::ANY)
                .map_err(nativeError)?
                .ok_or_else(|| invalid("Native flow counter disappeared"))?;
            let socket = sockets
                .lookup(&key[..8], MapFlags::ANY)
                .map_err(nativeError)?;
            let owner = owners
                .lookup(&key[..8], MapFlags::ANY)
                .map_err(nativeError)?;
            records.push(flow(
                index,
                &key,
                &counts,
                socket.as_deref(),
                owner.as_deref(),
            )?);
            previous = Some(key);
        }
        Ok(flowSnapshot {
            context: measurementContext {
                byteBasis: "linuxCgroupSkbLengthV1".into(),
                processTimeBasis: "linuxBootTimeNs".into(),
            },
            records,
            losses: self.losses()?,
            truncated,
        })
    }
    pub(crate) fn readCounters(&self, index: u64, limit: usize) -> io::Result<trafficSnapshot> {
        let map = self.map("socketCounts")?;
        let owners = self.map("socketOwners")?;
        let mut previous: Option<[u8; 8]> = None;
        let mut records = Vec::new();
        let mut truncated = false;
        for _ in 0..=limit {
            let Some(key) = nextKey(map.as_fd().as_raw_fd(), previous.as_ref())? else {
                break;
            };
            let next = key;
            if records.len() == limit {
                truncated = true;
                break;
            }
            let counts = map
                .lookup(&next, MapFlags::ANY)
                .map_err(nativeError)?
                .ok_or_else(|| invalid("Observation counter disappeared"))?;
            let owner = owners.lookup(&next, MapFlags::ANY).map_err(nativeError)?;
            records.push(sample(
                index,
                u64::from_ne_bytes(next),
                &counts,
                owner.as_deref(),
            )?);
            previous = Some(next);
        }
        Ok(trafficSnapshot {
            context: measurementContext {
                byteBasis: "linuxCgroupSkbLengthV1".into(),
                processTimeBasis: "linuxBootTimeNs".into(),
            },
            records,
            truncated,
            losses: self.losses()?,
        })
    }
}

#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn embeddedAssetSchemasParseWithoutKernelLoading() {
        let object = openAsset().unwrap();
        assert_eq!(object.progs().count(), 8);
        assert_eq!(object.maps().count(), 7);
    }
    #[test]
    fn invalidScopeFailsBeforeKernelLoading() {
        let scope = File::open("/dev/null").unwrap();
        assert_eq!(
            validateScope(&scope).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(open(&scope).is_err());
    }
    #[test]
    fn typedCountersPreserveOperationEvidenceAndUnknowns() {
        let mut counts = [0u8; 24];
        counts[..8].copy_from_slice(&10u64.to_ne_bytes());
        counts[8..16].copy_from_slice(&20u64.to_ne_bytes());
        counts[16..20].copy_from_slice(&42u32.to_ne_bytes());
        let mut owner = [0u8; 16];
        owner[..8].copy_from_slice(&100u64.to_ne_bytes());
        owner[8..12].copy_from_slice(&42u32.to_ne_bytes());
        let result = sample(7, 1, &counts, Some(&owner)).unwrap();
        assert_eq!(
            (result.sampleIndex, result.sentBytes, result.receivedBytes),
            (7, 10, 20)
        );
        assert_eq!((result.ownerPid, result.processStartedNs), (42, 100));
        assert_eq!(result.identityState, "observed");
        assert_eq!(
            sample(7, 1, &counts, None).unwrap().identityState,
            "unknown"
        );
        owner[12..16].copy_from_slice(&1u32.to_ne_bytes());
        let result = sample(7, 1, &counts, Some(&owner)).unwrap();
        assert_eq!(result.identityState, "shared");
        assert_eq!((result.ownerPid, result.processStartedNs), (0, 0));
        owner[12..16].copy_from_slice(&2u32.to_ne_bytes());
        assert!(sample(7, 1, &counts, Some(&owner)).is_err());
        owner[12..16].fill(0);
        counts[16..20].copy_from_slice(&43u32.to_ne_bytes());
        assert_eq!(
            sample(7, 1, &counts, Some(&owner)).unwrap().identityState,
            "shared"
        );
        assert!(sample(7, 0, &counts, None).is_err());
        assert!(sample(7, 1, &counts[..20], None).is_err());
        assert!(sample(7, 1, &counts, Some(&owner[..8])).is_err());
    }
    #[test]
    fn bindingErrorsRetainClassificationAndSource() {
        let error = nativeError(libbpf_rs::Error::from_raw_os_error(libc::EPERM));
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(error.get_ref().unwrap().is::<libbpf_rs::Error>());
        assert_eq!(error.raw_os_error(), None);
    }
    #[test]
    fn nativeIterationFailureIsNotAnEmptyMap() {
        let file = File::open("/dev/null").unwrap();
        let result = nextKey::<8>(file.as_raw_fd(), None);
        assert!(result.is_err());
        assert!(result.unwrap_err().raw_os_error().is_some());
    }
    #[test]
    fn nativeFlowEndpointsUseNetworkByteOrderAndKeepPeersSeparate() {
        use crate::system::{addressFamily, socketProtocol};
        for family in [2u32, 10] {
            let mut key = [0u8; 56];
            key[..8].copy_from_slice(&7u64.to_ne_bytes());
            if family == 2 {
                key[8..12].copy_from_slice(&[127, 0, 0, 1]);
                key[24..28].copy_from_slice(&[127, 0, 0, 2]);
            } else {
                key[23] = 1;
                key[39] = 2;
            }
            key[40..44].copy_from_slice(&family.to_ne_bytes());
            key[44..48].copy_from_slice(&17u32.to_ne_bytes());
            key[48..50].copy_from_slice(&0x1234u16.to_be_bytes());
            key[50..52].copy_from_slice(&53u16.to_be_bytes());
            let mut counts = [0u8; 16];
            counts[..8].copy_from_slice(&512u64.to_ne_bytes());
            counts[8..].copy_from_slice(&64u64.to_ne_bytes());
            let first = flow(3, &key, &counts, None, None).unwrap();
            assert_eq!(first.nativeSocketCookie, Some(7));
            assert_eq!(
                first.family,
                if family == 2 {
                    addressFamily::ipv4
                } else {
                    addressFamily::ipv6
                }
            );
            assert_eq!(first.protocol, socketProtocol::udp);
            assert_eq!(first.localEndpoint.port, 0x1234);
            assert_eq!(first.remoteEndpoint.port, 53);
            assert_eq!(first.localEndpoint.scopeId, None);
            assert_eq!((first.sentBytes, first.receivedBytes), (512, 64));
            assert_eq!(first.identity, trafficIdentity::unknown);
            key[50..52].copy_from_slice(&443u16.to_be_bytes());
            let second = flow(3, &key, &counts, None, None).unwrap();
            assert_ne!(first.remoteEndpoint, second.remoteEndpoint);
            assert_eq!(first.nativeSocketCookie, second.nativeSocketCookie);
            assert!(flow(3, &key[..55], &counts, None, None).is_err());
            assert!(flow(3, &key, &counts[..15], None, None).is_err());
            key[52] = 1;
            assert!(flow(3, &key, &counts, None, None).is_err());
            key[52] = 0;
            if family == 2 {
                key[12] = 1;
                assert!(flow(3, &key, &counts, None, None).is_err());
                key[12] = 0;
            }
            key[44..48].copy_from_slice(&1u32.to_ne_bytes());
            assert_eq!(
                flow(3, &key, &counts, None, None).unwrap_err().kind(),
                io::ErrorKind::Unsupported
            );
        }
    }
    #[test]
    fn requestedPeersPreserveNativeRequestsAndRejectMalformedKeys() {
        use crate::system::{addressFamily, socketProtocol};
        for family in [2u32, 10] {
            let mut key = [0u8; 40];
            key[..8].copy_from_slice(&7u64.to_ne_bytes());
            if family == 2 {
                key[8..12].copy_from_slice(&[127, 0, 0, 1]);
            } else {
                key[23] = 1;
            }
            key[24..28].copy_from_slice(&family.to_ne_bytes());
            key[32..36].copy_from_slice(&u32::from(0x1234u16.to_be()).to_ne_bytes());
            for (protocol, expected) in [
                (6u32, Some(socketProtocol::tcp)),
                (17, Some(socketProtocol::udp)),
                (262, None),
            ] {
                key[28..32].copy_from_slice(&protocol.to_ne_bytes());
                for (operation, expectedOperation) in [
                    (1u32, peerOperation::connectAttempt),
                    (2, peerOperation::sendRequest),
                ] {
                    key[36..40].copy_from_slice(&operation.to_ne_bytes());
                    let result = requestedPeer(9, &key, &u64::MAX.to_ne_bytes()).unwrap();
                    assert_eq!(result.sampleIndex, 9);
                    assert_eq!(result.nativeSocketCookie, Some(7));
                    assert_eq!(
                        result.family,
                        if family == 2 {
                            addressFamily::ipv4
                        } else {
                            addressFamily::ipv6
                        }
                    );
                    assert_eq!(result.protocol, expected);
                    assert_eq!(result.nativeProtocol, Some(protocol));
                    assert_eq!(result.destinationPort, expected.map(|_| 0x1234));
                    assert_eq!(result.operation, expectedOperation);
                    assert_eq!(result.requestCount, u64::MAX);
                    assert_eq!(result.scopeId, None);
                }
            }
            let value = 0u64.to_ne_bytes();
            assert!(requestedPeer(0, &key[..39], &value).is_err());
            assert!(requestedPeer(0, &key, &value[..7]).is_err());
            let valid = key;
            for (offset, bytes) in [
                (24, 99u32.to_ne_bytes()),
                (32, 65536u32.to_ne_bytes()),
                (36, 3u32.to_ne_bytes()),
            ] {
                key = valid;
                key[offset..offset + 4].copy_from_slice(&bytes);
                assert!(requestedPeer(0, &key, &value).is_err());
            }
            key = valid;
            key[..8].fill(0);
            assert!(requestedPeer(0, &key, &value).is_err());
            if family == 2 {
                key = valid;
                key[12] = 1;
                assert!(requestedPeer(0, &key, &value).is_err());
            }
        }
    }
    #[test]
    fn identityNeverPromotesMissingCorrelationOrMalformedSharing() {
        let mut owner = [0u8; 16];
        owner[..8].copy_from_slice(&100u64.to_ne_bytes());
        owner[8..12].copy_from_slice(&42u32.to_ne_bytes());
        assert_eq!(
            identity(None, Some(&owner)).unwrap(),
            trafficIdentity::unknown
        );
        assert_eq!(
            identity(Some(0), Some(&owner)).unwrap(),
            trafficIdentity::operation {
                processId: 42,
                processStart: 100
            }
        );
        owner[12..].copy_from_slice(&1u32.to_ne_bytes());
        assert_eq!(
            identity(None, Some(&owner)).unwrap(),
            trafficIdentity::shared
        );
        owner[12..].copy_from_slice(&2u32.to_ne_bytes());
        assert!(identity(Some(u32::MAX), Some(&owner)).is_err());
    }
}
