//! Local byte-stream clients. Transport connection does not authenticate a peer.
#![allow(non_snake_case)]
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
