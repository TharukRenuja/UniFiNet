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
