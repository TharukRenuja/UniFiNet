//! Local byte-stream clients. Transport connection does not authenticate a peer.
#![allow(non_snake_case, non_camel_case_types)]
#[cfg(any(unix, windows))]
pub use crate::platform::local::localStream;
use std::{
    io,
    path::Path,
    time::{Duration, Instant},
};
#[cfg(unix)]
pub use tokio::net::UnixListener;
#[cfg(windows)]
pub use tokio::net::windows::named_pipe;

/// Connects to an absolute Unix socket path or a local Windows \\.\pipe\name.
/// Requires the caller's Tokio runtime with I/O and timers enabled. No payload,
/// lookup, listener, retry or background task is created. Pipe-busy remains a native error.
/// Dropping the future releases owned resources, but cannot undo a peer-observed connect.
/// Deadline is cooperative from first poll, with late-result rejection; synchronous native
/// calls/runtime stalls can exceed it. Later I/O needs separate bounds/deadlines.
/// Caller must authenticate the server before sending secrets or privileged requests.
#[cfg(any(unix, windows))]
pub async fn connectLocal(path: &Path, timeout: Duration) -> io::Result<localStream> {
    let started = Instant::now();
    if timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Local connection timeout must be nonzero",
        ));
    }
    let deadline = started.checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Local connection deadline is not representable",
        )
    })?;
    let expired = || io::Error::new(io::ErrorKind::TimedOut, "Local connection deadline expired");
    if Instant::now() >= deadline {
        return Err(expired());
    }
    let result = tokio::time::timeout_at(
        tokio::time::Instant::from_std(deadline),
        crate::platform::local::connect(path),
    )
    .await;
    if Instant::now() >= deadline {
        return Err(expired());
    }
    result.map_err(|_| expired())?
}

/// Connects to a Unix local server and checks its native UID before returning the stream.
/// expectedUserId must come from trusted deployment policy, never a server/request claim.
/// Root is allowed only when explicitly selected. No payload is sent or received here.
/// One cooperative deadline spans connection and inspection; mismatches/late results drop
/// the owned stream. Credentials identify the socket peer in its native namespace, not its
/// executable/signature or every future writer. Same-UID malware and transferred sockets
/// require stronger host policy. This does not secure endpoint installation or authorize actions.
#[cfg(unix)]
pub async fn connectLocalUser(
    path: &Path,
    expectedUserId: u32,
    timeout: Duration,
) -> io::Result<(localStream, localPeer)> {
    if expectedUserId == u32::MAX || timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid local server UID or deadline",
        ));
    }
    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Local verification deadline is not representable",
        )
    })?;
    let stream = connectLocal(path, crate::system::timeout::remaining(deadline)?).await?;
    let peer = inspectLocalPeer(&stream)?;
    crate::system::timeout::remaining(deadline)?;
    match &peer {
        localPeer::unixCredentials { userId, .. } if *userId == expectedUserId => {
            Ok((stream, peer))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Native local server UID does not match trusted policy",
        )),
    }
}

/// Native evidence on an established local transport, not action authorization,
/// a retained process identity, the current writer's credentials, or executable identity.
/// Credentials can describe connection/listener creation; transferred handles and PID reuse
/// prevent attributing every later message to that process. Namespace scope remains native.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum localPeer {
    unixCredentials {
        userId: u32,
        groupId: u32,
        processId: Option<u32>,
    },
    windowsPipeServerProcess {
        processId: u32,
    },
    windowsPipeClientProcess {
        processId: u32,
    },
}

/// Reads native peer evidence from a connected localStream without trusting message fields.
/// Unix works on either connected end. Windows localStream is the client end, so this
/// reports server PID evidence only; no Windows user/token/signing identity is inferred.
/// This synchronous native query may block; native failures remain errors.
/// macOS peer-PID inspection fails with ENOTCONN after the peer disconnects.
#[cfg(any(unix, windows))]
pub fn inspectLocalPeer(stream: &localStream) -> io::Result<localPeer> {
    crate::platform::local::inspectPeer(stream)
}

/// Reads native client PID evidence on a connected Windows server pipe instance.
/// No impersonation, token access, process opening or authorization is performed.
/// Caller must reject remote clients in its server configuration; PID evidence alone
/// does not establish locality or identity continuity.
#[cfg(windows)]
pub fn inspectLocalClient(stream: &named_pipe::NamedPipeServer) -> io::Result<localPeer> {
    crate::platform::local::inspectClient(stream)
}

/// Accepts at most one connection and checks native Unix peer UID before returning its stream.
/// The allow-list must come from trusted host policy, never the connecting request's claims.
/// Empty/oversized lists and reserved UID values are invalid. Root is not implicitly allowed.
/// No payload is read, filesystem permission changed, rejected-client loop or prompt started.
/// UID evidence is namespace-native connection evidence, not current-message writer identity:
/// transferred descriptors and shared/unmapped UIDs need separate host policy/action checks.
/// The caller owns private listener placement/permissions and per-action authorization.
#[cfg(unix)]
pub async fn acceptLocalUser(
    listener: &UnixListener,
    allowedUserIds: &[u32],
    timeout: Duration,
) -> io::Result<(localStream, localPeer)> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Local admission deadline must be positive and representable",
            )
        })?;
    if allowedUserIds.is_empty() || allowedUserIds.len() > 256 || allowedUserIds.contains(&u32::MAX)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Local admission needs1..=256 native UIDs without reserved values",
        ));
    }
    let expired = || io::Error::new(io::ErrorKind::TimedOut, "Local admission deadline expired");
    if Instant::now() >= deadline {
        return Err(expired());
    }
    let result =
        tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), listener.accept()).await;
    if Instant::now() >= deadline {
        return Err(expired());
    }
    let (stream, _) = result.map_err(|_| expired())??;
    let peer = inspectLocalPeer(&stream)?;
    if Instant::now() >= deadline {
        return Err(expired());
    }
    match &peer {
        localPeer::unixCredentials { userId, .. } if allowedUserIds.contains(userId) => {
            Ok((stream, peer))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Native local peer is not admitted by UID policy",
        )),
    }
}

/// Creates one local Windows pipe instance with a protected DACL granting read/write only
/// to an explicit numeric principal SID. Requires the caller's Tokio I/O runtime.
/// Rejects remote clients and existing pipe names; no inherited/default DACL or handle.
/// Group/well-known SIDs can admit many users: trusted policy must choose the principal.
/// The caller owns connect/read deadlines, server identity verification and action authorization.
/// No administrative approval, token inspection or privileged action is performed.
#[cfg(windows)]
pub fn createWindowsLocalServer(
    path: &Path,
    principalSid: &str,
) -> io::Result<named_pipe::NamedPipeServer> {
    crate::platform::local::createServer(path, principalSid)
}

/// Retains a query-only token for the Windows pipe client's last message read.
/// Read one bounded request first, then inspect before any further read, disconnect or
/// reconnect. The host must prevent concurrent readers and read-ahead across requests.
/// No payload is read here; this does not authenticate the server or authorize an action.
/// Rejects preexisting thread impersonation without replacing it. Synchronously restores
/// the server thread before returning; restoration failure aborts the process because
/// continuing could execute server work under the wrong identity. Native errors propagate.
/// Use the owned token for native token-aware policy; do not reopen its client's PID.
#[cfg(windows)]
pub fn inspectWindowsLocalClientToken(
    stream: &named_pipe::NamedPipeServer,
) -> io::Result<std::os::windows::io::OwnedHandle> {
    crate::platform::local::inspectClientToken(stream)
}

/// Bind a new Unix listener inside an existing effective-user-owned 0700 directory.
/// The embedding host controls the entire directory hierarchy and serializes its mutation.
/// Final parent symlinks and occupied endpoints are rejected; nothing is unlinked/chmodded.
/// Requires the caller's Tokio I/O runtime. Socket mode follows umask; the private directory
/// is the access boundary. Use native peer admission separately. Same-UID/privileged mutation
/// is outside this boundary. Dropping closes the listener but leaves its filesystem pathname;
/// explicit host-owned stale-path reconciliation is required. A failed post-bind directory
/// recheck can also leave the created pathname: do not blindly retry or delete it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn bindPrivateLocal(path: &Path) -> io::Result<UnixListener> {
    crate::platform::local::bindPrivate(path)
}

/// Query the connected Windows pipe object's owner as a canonical numeric SID.
/// Requires READ_CONTROL on the already owned handle. This is object-owner evidence,
/// not the current server process token, executable/signature or per-message writer identity.
#[cfg(windows)]
pub fn inspectWindowsLocalOwner(stream: &localStream) -> io::Result<String> {
    crate::platform::local::inspectOwner(stream)
}

/// Connect to a local Windows pipe and require its owner SID before returning the stream.
/// expectedOwnerSid is canonical numeric SID text from trusted deployment, not peer claims.
/// One cooperative deadline spans connect and owner inspection; no payload is transferred.
/// Mismatch, missing READ_CONTROL or late completion drops the owned stream. Same-owner
/// malware, privileged ownership changes and transferred server handles need stronger policy.
/// This does not verify server code/signature or guarantee the owner cannot change later.
#[cfg(windows)]
pub async fn connectWindowsLocalOwner(
    path: &Path,
    expectedOwnerSid: &str,
    timeout: Duration,
) -> io::Result<localStream> {
    crate::platform::local::validateOwnerSid(expectedOwnerSid)?;
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "Invalid local owner deadline")
        })?;
    let remaining = || {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|value| !value.is_zero())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "Local owner verification expired")
            })
    };
    let stream = connectLocal(path, remaining()?).await?;
    let owner = inspectWindowsLocalOwner(&stream)?;
    remaining()?;
    if owner != expectedOwnerSid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Pipe owner differs from trusted SID",
        ));
    }
    Ok(stream)
}
