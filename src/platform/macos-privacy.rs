#![allow(non_snake_case)]
use std::{fs::File, io, os::fd::AsRawFd};
fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Policy storage ownership or permissions rejected",
    )
}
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
pub(crate) fn validate(file: &File) -> io::Result<()> {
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
    use std::{fs::File, io, os::fd::AsRawFd};
    fn denied() -> io::Error {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Policy storage ownership or permissions rejected",
        )
    }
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
