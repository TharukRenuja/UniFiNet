//! HTTP/HTTPS through reqwest. Native APIs, errors and TLS validation are preserved.
#![allow(non_snake_case)]

pub use reqwest::*;
use std::{
    io,
    time::{Duration, Instant},
};

/// A reusable async client with explicit total-request and connect timeouts.
/// The caller supplies a Tokio runtime. Certificate verification stays enabled.
pub fn createClient(timeout: Duration) -> Result<Client> {
    Client::builder()
        .timeout(timeout)
        .connect_timeout(timeout)
        .build()
}

/// A blocking client for non-async callers; do not use it on a GUI/event thread.
pub fn createBlockingClient(timeout: Duration) -> Result<blocking::Client> {
    blocking::Client::builder()
        .timeout(timeout)
        .connect_timeout(timeout)
        .build()
}

fn bodyDeadline(timeout: Duration) -> io::Result<Instant> {
    if timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HTTP body timeout must be nonzero",
        ));
    }
    Instant::now().checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "HTTP body deadline is not representable",
        )
    })
}
fn bodyExpired() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "HTTP body deadline expired")
}
fn checkBodySize(length: Option<u64>, limit: usize) -> io::Result<()> {
    if length.is_some_and(|length| usize::try_from(length).map_or(true, |length| length > limit)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP body exceeds requested byte limit",
        ));
    }
    Ok(())
}
fn appendBody(body: &mut Vec<u8>, chunk: &[u8], limit: usize) -> io::Result<()> {
    if chunk.len() > limit.saturating_sub(body.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP body exceeds requested byte limit",
        ));
    }
    body.try_reserve(chunk.len()).map_err(io::Error::other)?;
    body.extend_from_slice(chunk);
    Ok(())
}
/// Collects response bytes with an explicit byte limit and cooperative whole-body deadline.
/// Consumes the response, preserving native read errors as I/O error sources. Partial data is
/// discarded on error/cancellation. Zero bytes permits only an empty body; HTTP status is unchanged.
/// Limits collected bytes, not native transport/decompression buffers, reserved Vec capacity or allocator overhead.
pub async fn readBody(
    mut response: Response,
    maxBytes: usize,
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    let until = bodyDeadline(timeout)?;
    checkBodySize(response.content_length(), maxBytes)?;
    let body = tokio::time::timeout_at(tokio::time::Instant::from_std(until), async {
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(io::Error::other)? {
            if Instant::now() >= until {
                return Err(bodyExpired());
            }
            appendBody(&mut body, &chunk, maxBytes)?;
        }
        Ok(body)
    })
    .await
    .map_err(|_| bodyExpired())??;
    if Instant::now() >= until {
        return Err(bodyExpired());
    }
    Ok(body)
}
/// Blocking equivalent; run on a worker. Native reads can block beyond this deadline, so configure
/// the response/client I/O timeout too. A late native return is rejected, not made interruptible.
/// Native read errors are retained; no partial body is returned or status policy imposed.
pub fn readBlockingBody(
    mut response: blocking::Response,
    maxBytes: usize,
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    use io::Read;
    let until = bodyDeadline(timeout)?;
    checkBodySize(response.content_length(), maxBytes)?;
    let mut body = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        if Instant::now() >= until {
            return Err(bodyExpired());
        }
        let result = response.read(&mut chunk);
        if Instant::now() >= until {
            return Err(bodyExpired());
        }
        let length = match result {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if length == 0 {
            return Ok(body);
        }
        appendBody(&mut body, &chunk[..length], maxBytes)?;
    }
}
