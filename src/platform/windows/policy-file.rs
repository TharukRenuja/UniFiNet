#![allow(non_snake_case, non_camel_case_types)]
use crate::control::storage::policyWriteError;
use std::{
    ffi::c_void,
    fs::File,
    io::{self, Read, Write},
    mem::{offset_of, size_of},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr,
};
use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_IF,
            FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION, FILE_SYNCHRONOUS_IO_NONALERT,
            FILE_WRITE_THROUGH, FileFsDeviceInformation, FileRenameInformation, NtCreateFile,
            NtQueryVolumeInformationFile, NtSetInformationFile,
        },
        System::SystemServices::{FILE_FS_DEVICE_INFORMATION, FILE_REMOTE_DEVICE},
    },
    Win32::{
        Foundation::{
            ERROR_NO_TOKEN, ERROR_SHARING_VIOLATION, INVALID_HANDLE_VALUE, LocalFree,
            OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, RtlNtStatusToDosError, UNICODE_STRING,
        },
        Security::{
            ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
            Authorization::{
                ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
                GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
            },
            DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetLengthSid,
            GetSecurityDescriptorControl, GetTokenInformation, IsValidAcl,
            IsValidSecurityDescriptor, IsValidSid, OWNER_SECURITY_INFORMATION, SE_DACL_PRESENT,
            SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER, TokenUser,
        },
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, CreateFileW, DELETE, FILE_ATTRIBUTE_DIRECTORY,
            FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DEVICE_DISK,
            FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
            FILE_SHARE_WRITE, FILE_TRAVERSE, FILE_TYPE_DISK, FileDispositionInfo,
            GetFileInformationByHandle, GetFileType, GetVolumeInformationByHandleW, OPEN_EXISTING,
            READ_CONTROL, SYNCHRONIZE, SetFileInformationByHandle,
        },
        System::{
            IO::IO_STATUS_BLOCK,
            SystemServices::{ACCESS_ALLOWED_ACE_TYPE, FILE_PERSISTENT_ACLS},
            Threading::{GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken},
        },
    },
};

pub(crate) struct nativePolicyFile {
    minimumBytes: usize,
    maximumBytes: usize,
    directory: File,
    lock: File,
    principal: Vec<u32>,
}
struct nativeMemory(*mut c_void);
impl Drop for nativeMemory {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}
fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Private policy storage rejected",
    )
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "Expected a bounded local drive directory",
    )
}
fn pathComponents(path: &[u16]) -> io::Result<Vec<&[u16]>> {
    if !(3..=32760).contains(&path.len())
        || !matches!(path[0], 65..=90 | 97..=122)
        || path[1..3] != [58, 92]
        || path.iter().any(|value| *value == 0 || *value == 47)
    {
        return Err(invalid());
    }
    if path.len() == 3 {
        return Ok(Vec::new());
    }
    let components: Vec<_> = path[3..].split(|value| *value == 92).collect();
    if components.len() > 256
        || components.iter().any(|part| {
            part.is_empty()
                || part.len() > 255
                || part.iter().any(|value| *value == 58)
                || matches!(part.last(), Some(32 | 46))
        })
    {
        return Err(invalid());
    }
    Ok(components)
}
fn currentPrincipal() -> io::Result<Vec<u32>> {
    let mut token = ptr::null_mut();
    if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_NO_TOKEN as i32) {
            return Err(error);
        }
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut buffer = vec![0usize; 4096 / size_of::<usize>()];
    let mut length = 0;
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            4096,
            &mut length,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if (length as usize) < size_of::<TOKEN_USER>() || length > 4096 {
        return Err(denied());
    }
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let start = buffer.as_ptr() as usize;
    let offset = (user.User.Sid as usize)
        .checked_sub(start)
        .ok_or_else(denied)?;
    if offset
        .checked_add(8)
        .is_none_or(|end| end > length as usize)
    {
        return Err(denied());
    }
    let bytes = unsafe {
        std::slice::from_raw_parts(
            buffer.as_ptr().cast::<u8>().add(offset),
            length as usize - offset,
        )
    };
    let sid = boundedSid(bytes)?;
    Ok(sid
        .as_chunks::<4>()
        .0
        .iter()
        .map(|part| u32::from_ne_bytes(*part))
        .collect())
}
fn boundedSid(bytes: &[u8]) -> io::Result<&[u8]> {
    if bytes.len() < 8 || bytes[1] > 15 {
        return Err(denied());
    }
    let length = 8 + usize::from(bytes[1]) * 4;
    let sid = bytes.get(..length).ok_or_else(denied)?;
    if unsafe { IsValidSid(sid.as_ptr().cast_mut().cast()) } == 0
        || unsafe { GetLengthSid(sid.as_ptr().cast_mut().cast()) } as usize != length
    {
        return Err(denied());
    }
    Ok(sid)
}
fn descriptor(text: &[u16]) -> io::Result<nativeMemory> {
    let mut value = ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            SDDL_REVISION_1,
            &mut value,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(nativeMemory(value))
}
fn privateDescriptor(principal: &[u32]) -> io::Result<nativeMemory> {
    let mut text = ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(principal.as_ptr().cast_mut().cast(), &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let allocation = nativeMemory(text.cast());
    let mut units = Vec::new();
    for index in 0..185 {
        let unit = unsafe { *text.add(index) };
        if unit == 0 {
            let sid = String::from_utf16(&units).map_err(|_| denied())?;
            let sddl: Vec<_> = format!("O:{sid}D:P(A;;FA;;;{sid})")
                .encode_utf16()
                .chain(Some(0))
                .collect();
            drop(allocation);
            return descriptor(&sddl);
        }
        units.push(unit);
    }
    Err(denied())
}
fn fileInfo(file: &File, directory: bool) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK
        || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
        || (!directory && info.nNumberOfLinks != 1)
    {
        return Err(denied());
    }
    Ok(info)
}
fn validate(file: &File, principal: &[u32], directory: bool) -> io::Result<()> {
    fileInfo(file, directory)?;
    let mut owner = ptr::null_mut();
    let mut acl: *mut ACL = ptr::null_mut();
    let mut descriptor = ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut acl,
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    let allocation = nativeMemory(descriptor);
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if descriptor.is_null()
        || owner.is_null()
        || acl.is_null()
        || unsafe { IsValidSecurityDescriptor(descriptor) } == 0
        || unsafe { IsValidSid(owner) } == 0
        || unsafe { EqualSid(owner, principal.as_ptr().cast_mut().cast()) } == 0
        || unsafe { IsValidAcl(acl) } == 0
    {
        return Err(denied());
    }
    let mut control = 0;
    let mut revision = 0;
    if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if control & (SE_DACL_PRESENT | SE_DACL_PROTECTED) != SE_DACL_PRESENT | SE_DACL_PROTECTED {
        return Err(denied());
    }
    let aclLength = unsafe { (*acl).AclSize } as usize;
    let count = unsafe { (*acl).AceCount };
    if aclLength < size_of::<ACL>() || count > 64 {
        return Err(denied());
    }
    for index in 0..u32::from(count) {
        let mut ace = ptr::null_mut();
        if unsafe { GetAce(acl, index, &mut ace) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let offset = (ace as usize)
            .checked_sub(acl as usize)
            .ok_or_else(denied)?;
        if offset < size_of::<ACL>()
            || offset
                .checked_add(size_of::<ACE_HEADER>())
                .is_none_or(|end| end > aclLength)
        {
            return Err(denied());
        }
        let header = unsafe { ptr::read_unaligned(ace.cast::<ACE_HEADER>()) };
        let size = usize::from(header.AceSize);
        if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE
            || offset.checked_add(size).is_none_or(|end| end > aclLength)
        {
            return Err(denied());
        }
        let bytes = unsafe { std::slice::from_raw_parts(ace.cast::<u8>(), size) };
        let sid = boundedSid(
            bytes
                .get(offset_of!(ACCESS_ALLOWED_ACE, SidStart)..)
                .ok_or_else(denied)?,
        )?;
        if unsafe {
            EqualSid(
                sid.as_ptr().cast_mut().cast(),
                principal.as_ptr().cast_mut().cast(),
            )
        } == 0
        {
            return Err(denied());
        }
    }
    drop(allocation);
    Ok(())
}
fn openRelative(
    directory: &File,
    name: &[u16],
    access: u32,
    share: u32,
    disposition: u32,
    isDirectory: bool,
    security: *mut c_void,
) -> io::Result<File> {
    let length = u16::try_from(name.len() * 2).map_err(|_| invalid())?;
    let mut name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: name.as_ptr().cast_mut(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: directory.as_raw_handle(),
        ObjectName: &mut name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: security.cast(),
        SecurityQualityOfService: ptr::null_mut(),
    };
    let mut status = IO_STATUS_BLOCK::default();
    let mut handle = ptr::null_mut();
    let result = unsafe {
        NtCreateFile(
            &mut handle,
            access | SYNCHRONIZE,
            &attributes,
            &mut status,
            ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            share,
            disposition,
            FILE_OPEN_REPARSE_POINT
                | FILE_SYNCHRONOUS_IO_NONALERT
                | if isDirectory {
                    FILE_DIRECTORY_FILE
                } else {
                    FILE_NON_DIRECTORY_FILE | FILE_WRITE_THROUGH
                },
            ptr::null(),
            0,
        )
    };
    if result < 0 {
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(result) } as i32,
        ));
    }
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(denied());
    }
    Ok(unsafe { File::from_raw_handle(handle) })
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
        let units: Vec<_> = path.as_os_str().encode_wide().take(32761).collect();
        let components = pathComponents(&units)?;
        let root = [units[0], 58, 92, 0];
        let root = unsafe {
            CreateFileW(
                root.as_ptr(),
                FILE_READ_ATTRIBUTES | FILE_TRAVERSE | READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if root == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let mut directory = unsafe { File::from_raw_handle(root) };
        fileInfo(&directory, true)?;
        for component in components {
            directory = openRelative(
                &directory,
                component,
                FILE_READ_ATTRIBUTES | FILE_TRAVERSE | READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_OPEN,
                true,
                ptr::null_mut(),
            )?;
            fileInfo(&directory, true)?;
        }
        let mut device = FILE_FS_DEVICE_INFORMATION::default();
        let mut status = IO_STATUS_BLOCK::default();
        let result = unsafe {
            NtQueryVolumeInformationFile(
                directory.as_raw_handle(),
                &mut status,
                (&mut device as *mut FILE_FS_DEVICE_INFORMATION).cast(),
                size_of::<FILE_FS_DEVICE_INFORMATION>() as u32,
                FileFsDeviceInformation,
            )
        };
        if result < 0 {
            return Err(io::Error::from_raw_os_error(
                unsafe { RtlNtStatusToDosError(result) } as i32,
            ));
        }
        if status.Information != size_of::<FILE_FS_DEVICE_INFORMATION>()
            || device.DeviceType != FILE_DEVICE_DISK
            || device.Characteristics & FILE_REMOTE_DEVICE != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Local disk policy storage required",
            ));
        }
        let principal = currentPrincipal()?;
        validate(&directory, &principal, true)?;
        let mut flags = 0;
        if unsafe {
            GetVolumeInformationByHandleW(
                directory.as_raw_handle(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut flags,
                ptr::null_mut(),
                0,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if flags & FILE_PERSISTENT_ACLS == 0 {
            return Err(denied());
        }
        let descriptor = privateDescriptor(&principal)?;
        let lock = openRelative(
            &directory,
            &"lock".encode_utf16().collect::<Vec<_>>(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            0,
            FILE_OPEN_IF,
            false,
            descriptor.0,
        )
        .map_err(|error| {
            if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) {
                io::Error::new(io::ErrorKind::WouldBlock, error)
            } else {
                error
            }
        })?;
        validate(&lock, &principal, false)?;
        if lock.metadata()?.len() != 0 {
            return Err(denied());
        }
        Ok(Self {
            minimumBytes,
            maximumBytes,
            directory,
            lock,
            principal,
        })
    }
    fn check(&self) -> io::Result<()> {
        if currentPrincipal()? != self.principal {
            return Err(denied());
        }
        validate(&self.directory, &self.principal, true)?;
        validate(&self.lock, &self.principal, false)?;
        if self.lock.metadata()?.len() != 0 {
            return Err(denied());
        }
        Ok(())
    }
    fn openPolicy(&self) -> io::Result<File> {
        let file = openRelative(
            &self.directory,
            &"policy".encode_utf16().collect::<Vec<_>>(),
            FILE_GENERIC_READ,
            FILE_SHARE_READ,
            FILE_OPEN,
            false,
            ptr::null_mut(),
        )?;
        validate(&file, &self.principal, false)?;
        Ok(file)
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
        let file = self.openPolicy()?;
        if !(self.minimumBytes as u64..=self.maximumBytes as u64).contains(&file.metadata()?.len())
        {
            return Err(invalid());
        }
        let mut bytes = Vec::new();
        file.take((self.maximumBytes + 1) as u64)
            .read_to_end(&mut bytes)?;
        if !(self.minimumBytes..=self.maximumBytes).contains(&bytes.len()) {
            return Err(invalid());
        }
        Ok(bytes)
    }
    pub(crate) fn replace(&mut self, bytes: &[u8]) -> io::Result<()> {
        let mut pending = None;
        let mut visible = false;
        let mut renamed = false;
        let result = (|| {
            self.check()?;
            if !(self.minimumBytes..=self.maximumBytes).contains(&bytes.len()) {
                return Err(invalid());
            }
            match self.openPolicy() {
                Ok(_) => (),
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error),
            }
            let descriptor = privateDescriptor(&self.principal)?;
            pending = Some(openRelative(
                &self.directory,
                &"pending".encode_utf16().collect::<Vec<_>>(),
                FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE,
                0,
                FILE_CREATE,
                false,
                descriptor.0,
            )?);
            let file = pending.as_mut().unwrap();
            validate(file, &self.principal, false)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            self.check()?;
            let name: Vec<_> = "policy".encode_utf16().collect();
            let size = size_of::<FILE_RENAME_INFORMATION>() + name.len() * 2;
            let mut rename = vec![0usize; size.div_ceil(size_of::<usize>())];
            let info = rename.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
            unsafe {
                (*info).Anonymous.ReplaceIfExists = true;
                (*info).RootDirectory = self.directory.as_raw_handle();
                (*info).FileNameLength = (name.len() * 2) as u32;
                ptr::copy_nonoverlapping(
                    name.as_ptr(),
                    ptr::addr_of_mut!((*info).FileName).cast::<u16>(),
                    name.len(),
                );
            }
            visible = true;
            let mut status = IO_STATUS_BLOCK::default();
            // Keep name resolution relative to the validated, retained directory handle.
            let result = unsafe {
                NtSetInformationFile(
                    file.as_raw_handle(),
                    &mut status,
                    info.cast(),
                    size as u32,
                    FileRenameInformation,
                )
            };
            if result < 0 {
                return Err(io::Error::from_raw_os_error(
                    unsafe { RtlNtStatusToDosError(result) } as i32,
                ));
            }
            renamed = true;
            // Windows has no portable directory fsync contract; flush the renamed write-through file.
            file.sync_all()
        })();
        result.map_err(|error: io::Error| {
            let mut temporaryMayRemain = visible && !renamed;
            // Never delete a handle after an ambiguous rename: it might now name published policy.
            if !visible && let Some(file) = &pending {
                let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
                temporaryMayRemain = unsafe {
                    SetFileInformationByHandle(
                        file.as_raw_handle(),
                        FileDispositionInfo,
                        (&disposition as *const FILE_DISPOSITION_INFO).cast(),
                        size_of::<FILE_DISPOSITION_INFO>() as u32,
                    )
                } == 0;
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
pub(crate) mod checks {
    use super::*;
    #[test]
    fn pathScopeRejectsAliasesStreamsAndTraversal() {
        for value in [r"C:\", r"C:\private\policy", r"d:\data"] {
            pathComponents(&value.encode_utf16().collect::<Vec<_>>()).unwrap();
        }
        for value in [
            r"relative",
            r"C:relative",
            r"\\host\share\data",
            r"\\?\C:\data",
            r"C:\data\..",
            r"C:\data\.",
            r"C:\data:stream",
            r"C:\data ",
            r"C:\data\",
            r"C:/data",
        ] {
            assert!(pathComponents(&value.encode_utf16().collect::<Vec<_>>()).is_err());
        }
    }
    #[test]
    fn privateDescriptorUsesNativeOwnerOnlyAcl() {
        let principal = currentPrincipal().unwrap();
        let descriptor = privateDescriptor(&principal).unwrap();
        assert_ne!(unsafe { IsValidSecurityDescriptor(descriptor.0) }, 0);
        let mut control = 0;
        let mut revision = 0;
        assert_ne!(
            unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) },
            0
        );
        assert_ne!(control & SE_DACL_PROTECTED, 0);
    }
    pub(crate) struct fixture(pub(crate) std::path::PathBuf);
    #[cfg(feature = "windowsPacket")]
    pub(crate) fn privateFixture() -> fixture {
        let descriptor = privateDescriptor(&currentPrincipal().unwrap()).unwrap();
        fixture::new(&descriptor)
    }
    impl fixture {
        fn new(descriptor: &nativeMemory) -> Self {
            use windows_sys::Win32::{
                Security::SECURITY_ATTRIBUTES, Storage::FileSystem::CreateDirectoryW,
            };
            let path = std::env::temp_dir().join(format!(
                "unifinetStore{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let name: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            let attributes = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor.0,
                bInheritHandle: 0,
            };
            assert_ne!(unsafe { CreateDirectoryW(name.as_ptr(), &attributes) }, 0);
            Self(path)
        }
    }
    impl Drop for fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn nativeRestartLockAndPendingCheckpoint() {
        use crate::control::{
            flows::{flowPolicyState, flowPolicyUpdate},
            storage::openPolicyFile,
        };
        let descriptor = privateDescriptor(&currentPrincipal().unwrap()).unwrap();
        let directory = fixture::new(&descriptor);
        let mut file = openPolicyFile(&directory.0).unwrap();
        assert_eq!(
            openPolicyFile(&directory.0).err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        let key = [29; 32];
        file.replace(&flowPolicyUpdate::revoke { revision: 17 }, &key, b"scope")
            .unwrap();
        assert!(directory.0.join("policy").is_file());
        assert!(!directory.0.join("pending").exists());
        file.replace(&flowPolicyUpdate::revoke { revision: 18 }, &key, b"scope")
            .unwrap();
        assert!(directory.0.join("policy").is_file());
        assert!(!directory.0.join("pending").exists());
        drop(file);
        let mut file = openPolicyFile(&directory.0).unwrap();
        let state = flowPolicyState::recover(file.read(&key, b"scope").unwrap(), 18).unwrap();
        assert_eq!(state.revision(), 18);
        assert!(state.snapshot().is_none());
        assert!(file.read(&[30; 32], b"scope").is_err());
        assert!(file.read(&key, b"other").is_err());
        let original = std::fs::read(directory.0.join("policy")).unwrap();
        // Ordinary fixture data is created only in this test's new private directory.
        std::fs::write(directory.0.join("pending"), b"reconcile").unwrap();
        let error = file
            .replace(&flowPolicyUpdate::revoke { revision: 19 }, &key, b"scope")
            .unwrap_err();
        let detail = error
            .get_ref()
            .unwrap()
            .downcast_ref::<policyWriteError>()
            .unwrap();
        assert!(!detail.replacementMayBeVisible);
        assert_eq!(
            std::fs::read(directory.0.join("pending")).unwrap(),
            b"reconcile"
        );
        assert_eq!(std::fs::read(directory.0.join("policy")).unwrap(), original);
    }
    #[test]
    fn nativeReservationLedgerUsesPrivateAclAndSurvivesReopen() {
        use crate::control::{
            firewall::{endpointBlock, endpointQuota},
            ledgerStorage::openLedgerFile,
            quotaLedger::quotaLedger,
            quotaRecovery::{commitQuotaReservation, recoverQuotaLedger},
        };
        let descriptor = privateDescriptor(&currentPrincipal().unwrap()).unwrap();
        let committedDirectory = fixture::new(&descriptor);
        let stagedDirectory = fixture::new(&descriptor);
        let mut committed = openLedgerFile(&committedDirectory.0).unwrap();
        let mut staged = openLedgerFile(&stagedDirectory.0).unwrap();
        assert_eq!(
            openLedgerFile(&committedDirectory.0).err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        let epoch = [9; 16];
        let key = [31; 32];
        let ledger = quotaLedger::new(
            epoch,
            1,
            &[endpointQuota {
                endpoint: endpointBlock {
                    address: "127.0.0.1".parse().unwrap(),
                    port: 443,
                    protocol: crate::system::socketProtocol::tcp,
                },
                budgetBytes: 100,
            }],
        )
        .unwrap();
        committed.replace(&ledger, &key, b"committed").unwrap();
        let authority = std::cell::Cell::new(1);
        let granted = std::cell::Cell::new(false);
        commitQuotaReservation(
            &mut committed,
            &mut staged,
            1,
            &epoch,
            0,
            40,
            &key,
            b"committed",
            b"staged",
            |expected, next| {
                assert_eq!(authority.get(), expected);
                authority.set(next);
                Ok(())
            },
            |lease| {
                assert_eq!(authority.get(), 2);
                assert_eq!(lease.rows()[0].allowanceBytes(), 40);
                granted.set(true);
                Ok(())
            },
        )
        .unwrap();
        assert!(granted.get());
        drop(committed);
        drop(staged);
        let committed = openLedgerFile(&committedDirectory.0).unwrap();
        let staged = openLedgerFile(&stagedDirectory.0).unwrap();
        let recovered = recoverQuotaLedger(
            &committed,
            &staged,
            authority.get(),
            &epoch,
            &key,
            b"committed",
            b"staged",
        )
        .unwrap();
        assert_eq!(recovered.rows()[0].reservedBytes(), 40);
        assert!(committed.read(&[32; 32], b"committed").is_err());
        assert!(
            recoverQuotaLedger(
                &committed,
                &staged,
                1,
                &epoch,
                &key,
                b"committed",
                b"staged"
            )
            .is_err()
        );
    }
    #[test]
    fn nativeUnprotectedAndForeignAclRejected() {
        for text in ["D:(A;;FA;;;WD)", "D:P(A;;FA;;;WD)", "D:NO_ACCESS_CONTROL"] {
            let descriptor =
                descriptor(&text.encode_utf16().chain(Some(0)).collect::<Vec<_>>()).unwrap();
            let directory = fixture::new(&descriptor);
            assert!(nativePolicyFile::open(&directory.0).is_err());
        }
    }
}
