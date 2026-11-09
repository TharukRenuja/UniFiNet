//! One pidfd-keyed task-storage cell; no numeric PID/start join or event-side allocation.
#![allow(non_snake_case, non_camel_case_types)]
use super::{
    executions::flag,
    observe::{nativeError, validateScope},
};
use crate::{
    observe::executions::{executionFaults, executionSample},
    system::processes::processHandle,
};
use libbpf_rs::{Link, MapCore, MapFlags, MapType, Object, ObjectBuilder, ProgramType};
use std::{
    ffi::OsStr,
    fs::File,
    io,
    os::fd::{AsRawFd, OwnedFd},
};

pub(crate) struct session {
    link: Option<Link>,
    object: Object,
    descriptor: OwnedFd,
}
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn openAsset() -> io::Result<libbpf_rs::OpenObject> {
    let object = ObjectBuilder::default()
        .open_memory(include_bytes!(concat!(env!("OUT_DIR"), "/bindings.bpf.o")))
        .map_err(nativeError)?;
    let programs = object.progs().collect::<Vec<_>>();
    if programs.len() != 1
        || programs[0].name() != OsStr::new("observeBoundExec")
        || programs[0].prog_type() != ProgramType::RawTracepoint
        || programs[0].section() != OsStr::new("raw_tp/sched_process_exec")
        || object.maps().count() != 3
    {
        return Err(invalid("Embedded process exec asset mismatch"));
    }
    for (name, key, value, count, kind, flags) in [
        (
            "boundExecution",
            4,
            24,
            0,
            MapType::TaskStorage,
            libbpf_rs::libbpf_sys::BPF_F_NO_PREALLOC,
        ),
        ("boundScope", 4, 4, 1, MapType::CgroupArray, 0),
        ("boundFaults", 4, 4, 3, MapType::Array, 0),
    ] {
        let map = object
            .maps()
            .find(|map| map.name() == OsStr::new(name))
            .ok_or_else(|| invalid("Embedded process exec map missing"))?;
        if (
            map.key_size(),
            map.value_size(),
            map.max_entries(),
            map.map_type(),
            map.map_flags(),
        ) != (key, value, count, kind, flags)
        {
            return Err(invalid("Embedded process exec map schema mismatch"));
        }
    }
    Ok(object)
}
pub(crate) fn open(scope: &File, process: &processHandle) -> io::Result<session> {
    validateScope(scope)?;
    let scope = scope.try_clone()?;
    let descriptor = process.executionDescriptor().try_clone_to_owned()?;
    let object = openAsset()?.load().map_err(nativeError)?;
    object
        .maps()
        .find(|map| map.name() == OsStr::new("boundScope"))
        .ok_or_else(|| invalid("Loaded process exec scope missing"))?
        .update(
            &0u32.to_ne_bytes(),
            &scope.as_raw_fd().to_ne_bytes(),
            MapFlags::ANY,
        )
        .map_err(nativeError)?;
    object
        .maps()
        .find(|map| map.name() == OsStr::new("boundExecution"))
        .ok_or_else(|| invalid("Loaded process exec storage missing"))?
        .update(
            &descriptor.as_raw_fd().to_ne_bytes(),
            &[0; 24],
            MapFlags::NO_EXIST,
        )
        .map_err(nativeError)?;
    let link = object
        .progs_mut()
        .next()
        .ok_or_else(|| invalid("Loaded process exec program missing"))?
        .attach()
        .map_err(nativeError)?;
    Ok(session {
        link: Some(link),
        object,
        descriptor,
    })
}
impl Drop for session {
    fn drop(&mut self) {
        self.link.take();
    }
}
fn sample(bytes: &[u8]) -> io::Result<Option<executionSample>> {
    if bytes.len() != 24 || bytes[20..] != [0; 4] {
        return Err(invalid("Native process exec record shape mismatch"));
    }
    let executions = u64::from_ne_bytes(bytes[..8].try_into().unwrap());
    if executions == 0 {
        return Ok(None);
    }
    let processStartedNs = u64::from_ne_bytes(bytes[8..16].try_into().unwrap());
    let processId = u32::from_ne_bytes(bytes[16..20].try_into().unwrap());
    if processStartedNs == 0 || processId == 0 {
        return Err(invalid("Native process exec identity is zero"));
    }
    Ok(Some(executionSample {
        processId,
        processStartedNs,
        executions,
    }))
}
impl session {
    fn map(&self, name: &str) -> io::Result<libbpf_rs::Map<'_>> {
        self.object
            .maps()
            .find(|map| map.name() == OsStr::new(name))
            .ok_or_else(|| invalid("Loaded process exec map missing"))
    }
    pub(crate) fn read(&self) -> io::Result<(Option<executionSample>, executionFaults)> {
        let bytes = self
            .map("boundExecution")?
            .lookup(&self.descriptor.as_raw_fd().to_ne_bytes(), MapFlags::ANY)
            .map_err(nativeError)?
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "Retained task storage is unavailable",
                )
            })?;
        let sample = sample(&bytes)?;
        let diagnostics = self.map("boundFaults")?;
        let mut flags = [false; 3];
        for (index, result) in flags.iter_mut().enumerate() {
            let value = diagnostics
                .lookup(&(index as u32).to_ne_bytes(), MapFlags::ANY)
                .map_err(nativeError)?
                .ok_or_else(|| invalid("Process exec diagnostic missing"))?;
            *result = flag(&value)?;
        }
        Ok((
            sample,
            executionFaults {
                scopeCheckFailed: flags[0],
                identityReadFailed: flags[1],
                updateFailed: flags[2],
            },
        ))
    }
}

#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn embeddedPidfdSchemasAndScopeValidationNeedNoKernelLoad() {
        assert_eq!(openAsset().unwrap().maps().count(), 3);
        let process = crate::system::processes::openProcess(std::process::id()).unwrap();
        assert_eq!(
            open(&File::open("/dev/null").unwrap(), &process)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        let descriptor = process.executionDescriptor().try_clone_to_owned().unwrap();
        assert_ne!(
            descriptor.as_raw_fd(),
            process.executionDescriptor().as_raw_fd()
        );
        let flags = unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
    }
    #[test]
    fn taskStorageStartupAndNativeRecordValidationStayExplicit() {
        assert_eq!(sample(&[0; 24]).unwrap(), None);
        let mut bytes = [0; 24];
        bytes[..8].copy_from_slice(&7u64.to_ne_bytes());
        bytes[8..16].copy_from_slice(&456u64.to_ne_bytes());
        bytes[16..20].copy_from_slice(&123u32.to_ne_bytes());
        assert_eq!(sample(&bytes).unwrap().unwrap().executions, 7);
        for length in 0..24 {
            assert!(sample(&bytes[..length]).is_err());
        }
        assert!(sample(&[0; 25]).is_err());
        bytes[20] = 1;
        assert!(sample(&bytes).is_err());
        bytes[20] = 0;
        bytes[8..16].fill(0);
        assert!(sample(&bytes).is_err());
        bytes[8..16].copy_from_slice(&456u64.to_ne_bytes());
        bytes[16..20].fill(0);
        assert!(sample(&bytes).is_err());
    }
}
