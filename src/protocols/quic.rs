//! Explicit QUIC handshakes on caller-owned endpoints and Tokio runtimes.
#![allow(non_snake_case)]
pub use quinn;
use std::{
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
/// System-verifying TLS defaults, without a client certificate or implicit ALPN policy.
/// Native trust initialization can block; it is separate from handshake deadlines.
pub fn createQuicConfig() -> io::Result<quinn::ClientConfig> {
    let tls = crate::protocols::tls::createTlsConfig()?;
    let crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
    Ok(quinn::ClientConfig::new(Arc::new(crypto)))
}
fn deadline(timeout: Duration) -> io::Result<Instant> {
    if timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "QUIC timeout must be nonzero",
        ));
    }
    Instant::now().checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "QUIC deadline is not representable",
        )
    })
}
fn expired() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "QUIC handshake deadline expired")
}
async fn completeHandshake(
    attempt: quinn::Connecting,
    until: Instant,
) -> io::Result<quinn::Connection> {
    let connection = tokio::time::timeout_at(tokio::time::Instant::from_std(until), attempt)
        .await
        .map_err(|_| expired())?
        .map_err(io::Error::from)?;
    if Instant::now() >= until {
        connection.close(0u32.into(), b"Handshake deadline expired");
        return Err(expired());
    }
    Ok(connection)
}
/// Connects to a numeric destination using an explicit native client configuration.
/// Identity verification follows that configuration. No target DNS lookup, 0-RTT or application data.
/// Platform certificate verification may perform its own native network/cache operations.
/// The caller owns endpoint binding, transport limits and subsequent streams/close/wait_idle.
/// Timeout/cancellation drops only this attempt, not other endpoint connections; native draining
/// and driver tasks can continue. Deadlines are cooperative; synchronous verification can run late.
pub async fn connectQuic(
    endpoint: &quinn::Endpoint,
    address: SocketAddr,
    serverName: &str,
    config: quinn::ClientConfig,
    timeout: Duration,
) -> io::Result<quinn::Connection> {
    let until = deadline(timeout)?;
    if serverName.is_empty() || serverName.len() > 255 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "QUIC server identity must be bounded and nonempty",
        ));
    }
    let attempt = endpoint
        .connect_with(config, address, serverName)
        .map_err(io::Error::other)?;
    completeHandshake(attempt, until).await
}
/// Completes one incoming handshake; endpoint/server keys, ALPN and client-auth policy are caller-owned.
/// Consumes the incoming attempt: invalid input refuses it, and failure/cancellation drops it.
/// Native closing/draining can continue; no whole-endpoint close or listener lifecycle is imposed.
pub async fn acceptQuic(
    incoming: quinn::Incoming,
    timeout: Duration,
) -> io::Result<quinn::Connection> {
    let until = deadline(timeout)?;
    let attempt = incoming.accept().map_err(io::Error::from)?;
    completeHandshake(attempt, until).await
}
