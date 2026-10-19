//! Owned libbpf host for the embedded, build-time-compiled kernel asset.
#![allow(non_snake_case, non_camel_case_types)]
use crate::observe::{
    accounting::{counterSample, measurementContext},
    traffic::{observationLosses, trafficSnapshot},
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
fn nativeError(error: libbpf_rs::Error) -> io::Error {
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
fn validateScope(scope: &File) -> io::Result<()> {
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
        ("socketCounts", 8, 24, 16384, MapType::Hash),
        ("socketOwners", 8, 16, 16384, MapType::Hash),
        ("missedUpdates", 4, 8, 2, MapType::Array),
        ("missedPeers", 4, 8, 1, MapType::Array),
        ("tupleLoss", 4, 8, 2, MapType::Array),
        ("requestedPeers", 40, 8, 16384, MapType::Hash),
        ("observedTuples", 56, 16, 16384, MapType::Hash),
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
    let mut pid = 0;
    let mut started = 0;
    let mut identity = "unknown";
    if let Some(owner) = owner {
        let ownerPid = u32::from_ne_bytes(owner[8..12].try_into().unwrap());
        let shared = u32::from_ne_bytes(owner[12..16].try_into().unwrap());
        if shared > 1 {
            return Err(invalid("Native observation sharing flag invalid"));
        }
        if shared != 0 || counterPid == u32::MAX || (counterPid != 0 && counterPid != ownerPid) {
            identity = "shared";
        } else if ownerPid != 0 && number(&owner[..8])? != 0 {
            pid = ownerPid;
            started = number(&owner[..8])?;
            identity = "observed";
        }
    } else if counterPid == u32::MAX {
        identity = "shared";
    }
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
fn nextKey(fd: i32, previous: Option<&[u8; 8]>) -> io::Result<Option<[u8; 8]>> {
    let mut next = [0; 8];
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
            losses: observationLosses {
                missedCounterUpdates: self.loss("missedUpdates", 0)?,
                missedOwners: self.loss("missedUpdates", 1)?,
                missedPeers: self.loss("missedPeers", 0)?,
                unsupportedTuples: self.loss("tupleLoss", 0)?,
                missedTuples: self.loss("tupleLoss", 1)?,
            },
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
        let result = nextKey(file.as_raw_fd(), None);
        assert!(result.is_err());
        assert!(result.unwrap_err().raw_os_error().is_some());
    }
}
