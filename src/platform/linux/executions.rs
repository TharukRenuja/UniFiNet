//! Separate successful-exec asset; the existing traffic asset/attachment contract is unchanged.
#![allow(non_snake_case, non_camel_case_types)]
use super::observe::{nativeError, nextKey, validateScope};
use crate::observe::executions::{executionFaults, executionSample};
use libbpf_rs::{Link, MapCore, MapFlags, MapType, Object, ObjectBuilder};
use std::{collections::HashSet, ffi::OsStr, fs::File, io, os::fd::AsFd, os::fd::AsRawFd};

pub(crate) struct session {
    link: Option<Link>,
    object: Object,
}
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn openAsset() -> io::Result<libbpf_rs::OpenObject> {
    let object = ObjectBuilder::default()
        .open_memory(include_bytes!(concat!(
            env!("OUT_DIR"),
            "/executions.bpf.o"
        )))
        .map_err(nativeError)?;
    let programs = object.progs().collect::<Vec<_>>();
    if programs.len() != 1
        || programs[0].name() != OsStr::new("observeExecution")
        || programs[0].prog_type() != libbpf_rs::ProgramType::RawTracepoint
        || programs[0].section() != OsStr::new("raw_tp/sched_process_exec")
        || object.maps().count() != 3
    {
        return Err(invalid("Embedded exec asset contract mismatch"));
    }
    for (name, key, value, count, kind) in [
        ("executionScope", 4, 4, 1, MapType::CgroupArray),
        ("executionCounts", 16, 8, 16384, MapType::Hash),
        ("executionFaults", 4, 4, 3, MapType::Array),
    ] {
        let map = object
            .maps()
            .find(|map| map.name() == OsStr::new(name))
            .ok_or_else(|| invalid("Embedded exec map missing"))?;
        if (
            map.key_size(),
            map.value_size(),
            map.max_entries(),
            map.map_type(),
        ) != (key, value, count, kind)
        {
            return Err(invalid("Embedded exec map schema mismatch"));
        }
    }
    Ok(object)
}
pub(crate) fn open(scope: &File) -> io::Result<session> {
    validateScope(scope)?;
    let scope = scope.try_clone()?;
    let object = openAsset()?.load().map_err(nativeError)?;
    object
        .maps()
        .find(|map| map.name() == OsStr::new("executionScope"))
        .ok_or_else(|| invalid("Loaded exec scope missing"))?
        .update(
            &0u32.to_ne_bytes(),
            &scope.as_raw_fd().to_ne_bytes(),
            MapFlags::ANY,
        )
        .map_err(nativeError)?;
    let link = object
        .progs_mut()
        .next()
        .ok_or_else(|| invalid("Loaded exec program missing"))?
        .attach()
        .map_err(nativeError)?;
    Ok(session {
        link: Some(link),
        object,
    })
}
impl Drop for session {
    fn drop(&mut self) {
        self.link.take();
    }
}
fn sample(key: &[u8], value: &[u8]) -> io::Result<executionSample> {
    if key.len() != 16 || value.len() != 8 || key[12..] != [0; 4] {
        return Err(invalid("Native exec record shape mismatch"));
    }
    let record = executionSample {
        processStartedNs: u64::from_ne_bytes(key[..8].try_into().unwrap()),
        processId: u32::from_ne_bytes(key[8..12].try_into().unwrap()),
        executions: u64::from_ne_bytes(value.try_into().unwrap()),
    };
    if record.processStartedNs == 0 || record.processId == 0 || record.executions == 0 {
        return Err(invalid("Native exec identity/count is zero"));
    }
    Ok(record)
}
pub(super) fn flag(value: &[u8]) -> io::Result<bool> {
    match value {
        value if value == 0u32.to_ne_bytes() => Ok(false),
        value if value == 1u32.to_ne_bytes() => Ok(true),
        _ => Err(invalid("Invalid native exec diagnostic flag")),
    }
}
impl session {
    fn map(&self, name: &str) -> io::Result<libbpf_rs::Map<'_>> {
        self.object
            .maps()
            .find(|map| map.name() == OsStr::new(name))
            .ok_or_else(|| invalid("Loaded exec map missing"))
    }
    pub(crate) fn read(
        &self,
        limit: usize,
    ) -> io::Result<(Vec<executionSample>, executionFaults, bool)> {
        let counts = self.map("executionCounts")?;
        let mut records = Vec::new();
        let mut seen = HashSet::new();
        let mut previous = None;
        let mut truncated = false;
        for _ in 0..=limit {
            let Some(key) = nextKey::<16>(counts.as_fd().as_raw_fd(), previous.as_ref())? else {
                break;
            };
            if !seen.insert(key) {
                return Err(invalid("Native exec iteration repeated a key"));
            }
            if records.len() == limit {
                truncated = true;
                break;
            }
            let value = counts
                .lookup(&key, MapFlags::ANY)
                .map_err(nativeError)?
                .ok_or_else(|| invalid("Native exec record disappeared"))?;
            records.push(sample(&key, &value)?);
            previous = Some(key);
        }
        let diagnostics = self.map("executionFaults")?;
        let mut flags = [false; 3];
        for (index, result) in flags.iter_mut().enumerate() {
            let value = diagnostics
                .lookup(&(index as u32).to_ne_bytes(), MapFlags::ANY)
                .map_err(nativeError)?
                .ok_or_else(|| invalid("Native exec diagnostic missing"))?;
            *result = flag(&value)?;
        }
        Ok((
            records,
            executionFaults {
                scopeCheckFailed: flags[0],
                identityReadFailed: flags[1],
                updateFailed: flags[2],
            },
            truncated,
        ))
    }
}

#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn embeddedSchemasAndInvalidScopeRequireNoKernelLoad() {
        assert_eq!(openAsset().unwrap().progs().count(), 1);
        assert_eq!(
            open(&File::open("/dev/null").unwrap())
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    #[test]
    fn nativeExecRecordsAndStickyFlagsAreStrict() {
        let mut key = [0u8; 16];
        key[..8].copy_from_slice(&123u64.to_ne_bytes());
        key[8..12].copy_from_slice(&456u32.to_ne_bytes());
        let value = 7u64.to_ne_bytes();
        assert_eq!(sample(&key, &value).unwrap().executions, 7);
        for length in 0..16 {
            assert!(sample(&key[..length], &value).is_err());
        }
        for length in 0..8 {
            assert!(sample(&key, &value[..length]).is_err());
        }
        assert!(sample(&key, &0u64.to_ne_bytes()).is_err());
        key[12] = 1;
        assert!(sample(&key, &value).is_err());
        key[12] = 0;
        key[..8].fill(0);
        assert!(sample(&key, &value).is_err());
        key[..8].copy_from_slice(&123u64.to_ne_bytes());
        key[8..12].fill(0);
        assert!(sample(&key, &value).is_err());
        assert!(!flag(&0u32.to_ne_bytes()).unwrap());
        assert!(flag(&1u32.to_ne_bytes()).unwrap());
        assert!(flag(&2u32.to_ne_bytes()).is_err());
        assert!(flag(&[0; 3]).is_err());
    }
}
