#![allow(non_snake_case, non_camel_case_types)]
use crate::control::storage::policyWriteError;
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::Path,
};

pub(crate) struct nativePolicyFile {
    minimumBytes: usize,
    maximumBytes: usize,
    directory: File,
    lock: File,
    owner: libc::uid_t,
}
fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Policy storage ownership or permissions rejected",
    )
}
fn validate(file: &File, owner: libc::uid_t, directory: bool) -> io::Result<()> {
    let metadata = file.metadata()?;
    if metadata.uid() != owner
        || metadata.mode() & 0o7777 != if directory { 0o700 } else { 0o600 }
        || if directory {
            !metadata.is_dir()
        } else {
            !metadata.is_file() || metadata.nlink() != 1
        }
    {
        return Err(denied());
    }
    #[cfg(target_os = "macos")]
    macosPrivacy::validate(file)?;
    Ok(())
}
fn openAt(directory: &File, name: &CStr, flags: i32) -> io::Result<File> {
    let descriptor = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            0o600,
        )
    };
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(descriptor) })
}
impl nativePolicyFile {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        Self::openBounded(path, 49, 5681)
    }
    pub(crate) fn openQuota(path: &Path) -> io::Result<Self> {
        Self::openBounded(path, 53, 9269)
    }
    pub(crate) fn openLedger(path: &Path) -> io::Result<Self> {
        Self::openBounded(path, 73, 9289)
    }
    pub(crate) fn openRevision(path: &Path) -> io::Result<Self> {
        Self::openBounded(path, 57, 57)
    }
    fn openBounded(path: &Path, minimumBytes: usize, maximumBytes: usize) -> io::Result<Self> {
        if !path.is_absolute()
            || path.as_os_str().as_bytes().len() > 4096
            || path.as_os_str().as_bytes().ends_with(b"/")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "An absolute private directory is required",
            ));
        }
        let name = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Invalid directory"))?;
        let descriptor = unsafe {
            libc::open(
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if descriptor < 0 {
            return Err(io::Error::last_os_error());
        }
        let directory = unsafe { File::from_raw_fd(descriptor) };
        let owner = unsafe { libc::geteuid() };
        validate(&directory, owner, true)?;
        let lock = openAt(&directory, c"lock", libc::O_RDWR | libc::O_CREAT)?;
        validate(&lock, owner, false)?;
        if lock.metadata()?.len() != 0 {
            return Err(denied());
        }
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let result = Self {
            minimumBytes,
            maximumBytes,
            directory,
            lock,
            owner,
        };
        result.check()?;
        Ok(result)
    }
    fn check(&self) -> io::Result<()> {
        if unsafe { libc::geteuid() } != self.owner {
            return Err(denied());
        }
        validate(&self.directory, self.owner, true)?;
        validate(&self.lock, self.owner, false)?;
        let named = openAt(&self.directory, c"lock", libc::O_RDONLY)?;
        validate(&named, self.owner, false)?;
        let retained = self.lock.metadata()?;
        let current = named.metadata()?;
        if retained.dev() != current.dev() || retained.ino() != current.ino() || current.len() != 0
        {
            return Err(denied());
        }
        Ok(())
    }
    pub(crate) fn read(&self) -> io::Result<Vec<u8>> {
        // Missing lock identity is not an absent policy checkpoint.
        self.check().map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                denied()
            } else {
                error
            }
        })?;
        let file = openAt(&self.directory, c"policy", libc::O_RDONLY)?;
        validate(&file, self.owner, false)?;
        if !(self.minimumBytes as u64..=self.maximumBytes as u64).contains(&file.metadata()?.len())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid checkpoint size",
            ));
        }
        let mut bytes = Vec::new();
        file.take((self.maximumBytes + 1) as u64)
            .read_to_end(&mut bytes)?;
        if !(self.minimumBytes..=self.maximumBytes).contains(&bytes.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid checkpoint size",
            ));
        }
        Ok(bytes)
    }
    pub(crate) fn replace(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.replaceWithSync(bytes, File::sync_all)
    }
    fn replaceWithSync(
        &mut self,
        bytes: &[u8],
        syncDirectory: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut created = false;
        let mut renamed = false;
        let mut visible = false;
        let result = (|| {
            self.check()?;
            if !(self.minimumBytes..=self.maximumBytes).contains(&bytes.len()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Invalid checkpoint size",
                ));
            }
            match openAt(&self.directory, c"policy", libc::O_RDONLY) {
                Ok(file) => validate(&file, self.owner, false)?,
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error),
            }
            let mut pending = openAt(
                &self.directory,
                c"pending",
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            )?;
            created = true;
            validate(&pending, self.owner, false)?;
            pending.write_all(bytes)?;
            pending.sync_all()?;
            self.check()?;
            visible = true;
            if unsafe {
                libc::renameat(
                    self.directory.as_raw_fd(),
                    c"pending".as_ptr(),
                    self.directory.as_raw_fd(),
                    c"policy".as_ptr(),
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            renamed = true;
            syncDirectory(&self.directory)
        })();
        result.map_err(|error| {
            let mut temporaryMayRemain = false;
            if created
                && !renamed
                && unsafe { libc::unlinkat(self.directory.as_raw_fd(), c"pending".as_ptr(), 0) }
                    != 0
            {
                temporaryMayRemain = io::Error::last_os_error().kind() != io::ErrorKind::NotFound;
            }
            io::Error::new(
                error.kind(),
                policyWriteError {
                    replacementMayBeVisible: visible,
                    nativeOsError: error.raw_os_error(),
                    temporaryMayRemain,
                },
            )
        })
    }
}

#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn fixedProfilesPreserveIndependentBounds() {
        use std::os::unix::fs::DirBuilderExt;
        let path = std::env::temp_dir().join(format!(
            "unifinetStoreBounds{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        for (profile, minimum, maximum) in [(0, 49, 5681), (1, 53, 9269), (2, 73, 9289)] {
            let mut store = match profile {
                0 => nativePolicyFile::open(&path),
                1 => nativePolicyFile::openQuota(&path),
                _ => nativePolicyFile::openLedger(&path),
            }.unwrap();
            for length in [minimum, maximum] {
                store.replace(&vec![7; length]).unwrap();
                assert_eq!(store.read().unwrap().len(), length);
                for invalid in [minimum - 1, maximum + 1] {
                    let error = store.replace(&vec![8; invalid]).unwrap_err();
                    let detail = error
                        .get_ref()
                        .unwrap()
                        .downcast_ref::<policyWriteError>()
                        .unwrap();
                    assert!(!detail.replacementMayBeVisible);
                    assert!(!detail.temporaryMayRemain);
                    assert_eq!(store.read().unwrap().len(), length);
                }
            }
            for invalid in [minimum - 1, maximum + 1] {
                std::fs::write(path.join("policy"), vec![7; invalid]).unwrap();
                assert_eq!(store.read().unwrap_err().kind(), io::ErrorKind::InvalidData);
            }
        }
        std::fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn syncFailureDoesNotRollBackVisibleReplacement() {
        use std::os::unix::fs::DirBuilderExt;
        let path = std::env::temp_dir().join(format!(
            "unifinetStoreSync{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        let mut store = nativePolicyFile::open(&path).unwrap();
        let error = store
            .replaceWithSync(&[7; 49], |_| Err(io::Error::from_raw_os_error(libc::EIO)))
            .unwrap_err();
        let detail = error
            .get_ref()
            .unwrap()
            .downcast_ref::<policyWriteError>()
            .unwrap();
        assert!(detail.replacementMayBeVisible);
        assert!(!detail.temporaryMayRemain);
        assert_eq!(detail.nativeOsError, Some(libc::EIO));
        assert_eq!(store.read().unwrap(), vec![7; 49]);
        drop(store);
        std::fs::remove_dir_all(path).unwrap();
    }
}

#[cfg(target_os = "macos")]
mod macosPrivacy {
    use super::*;
    use std::{ffi::c_void, mem::MaybeUninit, ptr};
    // Public sys/acl.h ABI; opaque ACL objects never expose native layout.
    unsafe extern "C" {
        fn acl_get_fd_np(fd: libc::c_int, kind: libc::c_int) -> *mut c_void;
        fn acl_valid(acl: *mut c_void) -> libc::c_int;
        fn acl_get_entry(
            acl: *mut c_void,
            entryId: libc::c_int,
            entry: *mut *mut c_void,
        ) -> libc::c_int;
        fn acl_free(acl: *mut c_void) -> libc::c_int;
    }
    fn emptyAcl(acl: *mut c_void) -> io::Result<()> {
        if unsafe { acl_valid(acl) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut entry = ptr::null_mut();
        // Darwin returns0 for an entry; a validated empty ACL returns-1/EINVAL.
        match unsafe { acl_get_entry(acl, 0, &mut entry) } {
            0 => return Err(denied()),
            -1 => (),
            _ => return Err(denied()),
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EINVAL) {
            Ok(())
        } else {
            Err(error)
        }
    }
    pub(super) fn validate(file: &File) -> io::Result<()> {
        let mut volume = MaybeUninit::<libc::statfs>::uninit();
        if unsafe { libc::fstatfs(file.as_raw_fd(), volume.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { volume.assume_init() }.f_flags & (libc::MNT_IGNORE_OWNERSHIP as u32) != 0 {
            return Err(denied());
        }
        // ACL_TYPE_EXTENDED from Apple sys/acl.h.
        let acl = unsafe { acl_get_fd_np(file.as_raw_fd(), 0x100) };
        if acl.is_null() {
            let error = io::Error::last_os_error();
            // The pinned object exists; Darwin filesec reports an absent ACL as ENOENT.
            return if error.raw_os_error() == Some(libc::ENOENT) {
                Ok(())
            } else {
                Err(error)
            };
        }
        let result = emptyAcl(acl);
        let released = unsafe { acl_free(acl) };
        if released != 0 && result.is_ok() {
            return Err(io::Error::last_os_error());
        }
        result
    }
    #[cfg(test)]
    mod checks {
        use super::*;
        unsafe extern "C" {
            fn acl_init(count: libc::c_int) -> *mut c_void;
            fn acl_create_entry(acl: *mut *mut c_void, entry: *mut *mut c_void) -> libc::c_int;
        }
        #[test]
        fn nativeEmptyAclAcceptedAndAnyEntryDenied() {
            let mut acl = unsafe { acl_init(1) };
            assert!(!acl.is_null());
            assert!(emptyAcl(acl).is_ok());
            let mut entry = ptr::null_mut();
            assert_eq!(unsafe { acl_create_entry(&mut acl, &mut entry) }, 0);
            let result = emptyAcl(acl);
            assert_eq!(unsafe { acl_free(acl) }, 0);
            assert!(result.is_err());
        }
    }
}
