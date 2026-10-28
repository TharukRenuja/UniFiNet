#![allow(non_snake_case)]
use std::{io, path::Path};
#[cfg(unix)]
pub use tokio::net::UnixStream as localStream;
#[cfg(windows)]
pub use tokio::net::windows::named_pipe::NamedPipeClient as localStream;

#[cfg(unix)]
pub(crate) async fn connect(path: &Path) -> io::Result<localStream> {
    use std::os::unix::ffi::OsStrExt;
    if !path.is_absolute() || path.as_os_str().as_bytes().contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Local socket needs an absolute pathname without NUL",
        ));
    }
    localStream::connect(path).await
}

#[cfg(any(windows, test))]
fn validatePipeName(name: &[u16]) -> io::Result<()> {
    let prefix = [92u16, 92, 46, 92, 112, 105, 112, 101, 92];
    let validPrefix = name.get(..prefix.len()).is_some_and(|head| {
        head.iter().zip(&prefix).all(|(&value, &expected)| {
            value == expected
                || (expected >= b'a' as u16 && expected <= b'z' as u16 && value == expected - 32)
        })
    });
    if !validPrefix
        || name.len() <= prefix.len()
        || name.len() > 256
        || name[prefix.len()..]
            .iter()
            .any(|&value| value == 0 || value == b'\\' as u16 || value == b'/' as u16)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected a bounded local named-pipe path",
        ));
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) async fn connect(path: &Path) -> io::Result<localStream> {
    use std::os::windows::ffi::OsStrExt;
    let name: Vec<u16> = path.as_os_str().encode_wide().take(257).collect();
    validatePipeName(&name)?;
    // Keep identification-only SQOS; do not grant an impersonation-level client token.
    tokio::net::windows::named_pipe::ClientOptions::new().open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn localPipeNamespaceIsExplicitAndBounded() {
        for name in [r"\\.\pipe\unifinet", r"\\.\PIPE\unifinet"] {
            validatePipeName(&name.encode_utf16().collect::<Vec<_>>()).unwrap();
        }
        for name in [
            r"\\remote\pipe\x",
            r"\\?\pipe\x",
            r"\\.\pipe\",
            r"\\.\pipe\x\y",
            r"\\.\pipe\x/y",
            "",
            "relative",
            "\\\\.\\pipe\\x\0y",
        ] {
            assert_eq!(
                validatePipeName(&name.encode_utf16().collect::<Vec<_>>())
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        let mut name: Vec<u16> = r"\\.\pipe\".encode_utf16().collect();
        name.resize(256, b'x' as u16);
        validatePipeName(&name).unwrap();
        name.push(b'x' as u16);
        assert!(validatePipeName(&name).is_err());
        let mut name: Vec<u16> = r"\\.\pipe\".encode_utf16().collect();
        name.push(0xd800);
        validatePipeName(&name).unwrap();
    }
}

#[cfg(unix)]
pub(crate) fn inspectPeer(stream: &localStream) -> io::Result<crate::protocols::local::localPeer> {
    let native = stream.peer_cred()?;
    let processId = match native.pid() {
        Some(value) if value < 0 => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Native peer PID is negative",
            ));
        }
        Some(0) | None => None,
        Some(value) => Some(value as u32),
    };
    Ok(crate::protocols::local::localPeer::unixCredentials {
        userId: native.uid(),
        groupId: native.gid(),
        processId,
    })
}

#[cfg(windows)]
pub(crate) fn inspectPeer(stream: &localStream) -> io::Result<crate::protocols::local::localPeer> {
    use std::os::windows::io::AsRawHandle;
    let mut processId = 0;
    // The borrowed owned stream keeps the native pipe handle valid for this query.
    if unsafe {
        windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId(
            stream.as_raw_handle(),
            &mut processId,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if processId == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Native server PID is zero",
        ));
    }
    Ok(crate::protocols::local::localPeer::windowsPipeServerProcess { processId })
}

#[cfg(windows)]
pub(crate) fn inspectClient(
    stream: &tokio::net::windows::named_pipe::NamedPipeServer,
) -> io::Result<crate::protocols::local::localPeer> {
    use std::os::windows::io::AsRawHandle;
    let mut processId = 0;
    // Only the connected server-side handle is accepted, without impersonation.
    if unsafe {
        windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId(
            stream.as_raw_handle(),
            &mut processId,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if processId == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Native client PID is zero",
        ));
    }
    Ok(crate::protocols::local::localPeer::windowsPipeClientProcess { processId })
}

#[cfg(any(windows, test))]
fn pipeSecurityDescriptor(principalSid: &str) -> io::Result<Vec<u16>> {
    // Numeric SID syntax prevents inserting additional SDDL trustees or ACEs.
    if principalSid.len() > 184
        || !principalSid.starts_with("S-1-")
        || principalSid[4..].split('-').count() < 2
        || principalSid[4..]
            .split('-')
            .any(|part| part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected a bounded numeric Windows SID",
        ));
    }
    Ok(format!("D:P(A;;GRGW;;;{principalSid})")
        .encode_utf16()
        .chain(Some(0))
        .collect())
}

#[cfg(windows)]
pub(crate) fn createServer(
    path: &Path,
    principalSid: &str,
) -> io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            SECURITY_ATTRIBUTES,
        },
    };
    let name: Vec<u16> = path.as_os_str().encode_wide().take(257).collect();
    validatePipeName(&name)?;
    let text = pipeSecurityDescriptor(principalSid)?;
    let mut descriptor = std::ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    #[allow(non_camel_case_types)]
    struct descriptorOwner(*mut std::ffi::c_void);
    impl Drop for descriptorOwner {
        fn drop(&mut self) {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
    let descriptor = descriptorOwner(descriptor);
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    // Windows copies the descriptor during creation; the owner outlives the native call.
    unsafe {
        tokio::net::windows::named_pipe::ServerOptions::new()
            .first_pipe_instance(true)
            .max_instances(1)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(
                path,
                (&mut attributes as *mut SECURITY_ATTRIBUTES).cast(),
            )
    }
}

#[cfg(test)]
mod securityTests {
    use super::*;
    #[test]
    fn explicitNumericPrincipalCannotInjectPolicy() {
        let text = pipeSecurityDescriptor("S-1-5-21-1-2-3-1000").unwrap();
        assert_eq!(
            String::from_utf16(&text[..text.len() - 1]).unwrap(),
            "D:P(A;;GRGW;;;S-1-5-21-1-2-3-1000)"
        );
        for sid in [
            "",
            "WD",
            "S-1-5",
            "S-1--5",
            "S-1-5-",
            "S-1-5-18)(A;;GA;;;WD)",
            "S-1-5-18\0",
            "S-1-5- 18",
        ] {
            assert!(pipeSecurityDescriptor(sid).is_err());
        }
        assert!(pipeSecurityDescriptor(&format!("S-1-5-{}", "1".repeat(185))).is_err());
    }
}

#[cfg(windows)]
pub(crate) fn inspectClientToken(
    stream: &tokio::net::windows::named_pipe::NamedPipeServer,
) -> io::Result<std::os::windows::io::OwnedHandle> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::{
        Foundation::ERROR_NO_TOKEN,
        Security::{RevertToSelf, TOKEN_QUERY},
        System::{
            Pipes::ImpersonateNamedPipeClient,
            Threading::{GetCurrentThread, OpenThreadToken},
        },
    };
    let mut token = std::ptr::null_mut();
    if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } != 0 {
        // Refuse to discard an identity installed by the host.
        drop(unsafe { OwnedHandle::from_raw_handle(token) });
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Thread already impersonates a principal",
        ));
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(ERROR_NO_TOKEN as i32) {
        return Err(error);
    }
    if unsafe { ImpersonateNamedPipeClient(stream.as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    #[allow(non_camel_case_types)]
    struct revertGuard;
    impl Drop for revertGuard {
        fn drop(&mut self) {
            // Returning on failure would leave shared runtime work impersonating a client.
            if unsafe { RevertToSelf() } == 0 {
                std::process::abort();
            }
        }
    }
    let guard = revertGuard;
    let result = if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } == 0
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedHandle::from_raw_handle(token) })
    };
    drop(guard);
    result
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn bindPrivate(path: &Path) -> io::Result<tokio::net::UnixListener> {
    use std::{
        fs::{self, OpenOptions},
        os::unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
        path::Component,
    };
    let bytes = path.as_os_str().as_bytes();
    if !path.is_absolute()
        || bytes.len() > 100
        || bytes.contains(&0)
        || bytes.ends_with(b"/")
        || path.file_name().is_none()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid private socket pathname",
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Missing socket directory"))?;
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(parent)?;
    let metadata = directory.metadata()?;
    let uid = unsafe { libc::geteuid() };
    let private = |entry: &fs::Metadata| {
        entry.is_dir() && entry.uid() == uid && entry.mode() & 0o7777 == 0o700
    };
    if !private(&metadata) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Socket directory is not private to the effective user",
        ));
    }
    #[cfg(target_os = "macos")]
    crate::platform::macosPrivacy::validate(&directory)?;
    // bind itself refuses occupied names; never remove an entry in preparation for binding.
    let listener = tokio::net::UnixListener::bind(path)?;
    let current = fs::symlink_metadata(parent)?;
    if !private(&current) || current.dev() != metadata.dev() || current.ino() != metadata.ino() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Socket directory changed during binding; pathname may remain",
        ));
    }
    Ok(listener)
}

#[cfg(windows)]
pub(crate) fn inspectOwner(stream: &localStream) -> io::Result<String> {
    use std::{ffi::c_void, os::windows::io::AsRawHandle, ptr};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_KERNEL_OBJECT},
            IsValidSid, OWNER_SECURITY_INFORMATION,
        },
    };
    #[allow(non_camel_case_types)]
    struct allocation(*mut c_void);
    impl Drop for allocation {
        fn drop(&mut self) {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
    let mut owner = ptr::null_mut();
    let mut descriptor = ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            stream.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let _descriptor = allocation(descriptor);
    if owner.is_null() || unsafe { IsValidSid(owner) } == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Pipe owner SID unavailable",
        ));
    }
    let mut text = ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(owner, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _text = allocation(text.cast());
    // Native successful conversion guarantees a NUL-terminated canonical SID string.
    let mut length = 0;
    while length <= 184 && unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    if length > 184 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Pipe owner SID exceeds bound",
        ));
    }
    String::from_utf16(unsafe { std::slice::from_raw_parts(text, length) }).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid pipe owner SID encoding",
        )
    })
}

#[cfg(windows)]
pub(crate) fn validateOwnerSid(sid: &str) -> io::Result<()> {
    pipeSecurityDescriptor(sid).map(|_| ())
}
