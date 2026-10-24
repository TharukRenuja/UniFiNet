//! Explicit TLS connections and server handshakes using the caller's Tokio runtime.
#![allow(non_snake_case)]
pub use rustls;
use rustls::{ClientConfig, pki_types::ServerName};
use rustls_platform_verifier::BuilderVerifierExt;
use std::{
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::net::TcpStream;
pub use tokio_rustls;
use tokio_rustls::TlsConnector;
pub use tokio_rustls::client::TlsStream;

/// Builds system-verifying TLS defaults with an explicit crypto provider and no client certificate.
/// Trust initialization is synchronous and separate from the connect/handshake deadline.
/// The returned native config permits ALPN or explicit private-root configuration by the caller.
pub fn createTlsConfig() -> io::Result<ClientConfig> {
    Ok(
        ClientConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_platform_verifier()
        .map_err(io::Error::other)?
        .with_no_client_auth(),
    )
}
fn expired() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "TLS connection deadline expired")
}
/// Connects to a numeric address and authenticates the separately supplied TLS server identity.
/// No target DNS lookup, retries, plaintext fallback or application data is sent by this function.
/// Platform certificate verification may perform its own native network/cache operations.
/// The cooperative deadline spans TCP setup and TLS handshake, not subsequent stream I/O.
/// Synchronous crypto/OS verification or a stalled runtime can delay return beyond the deadline.
pub async fn connectTls(
    address: SocketAddr,
    serverName: &str,
    config: Arc<ClientConfig>,
    timeout: Duration,
) -> io::Result<TlsStream<TcpStream>> {
    clientHandshake(TcpStream::connect(address), serverName, config, timeout).await
}
/// Upgrades an owned connected async stream after caller-verified protocol negotiation.
/// Does not send STARTTLS or validate its negotiation. Preserve unread bytes by passing
/// the full buffered transport; require successful TLS before credentials. No plaintext fallback.
/// The positive cooperative deadline covers this handshake only; later I/O needs bounds.
/// Invalid input, failure or cancellation drops the transport value. Shared/borrowed native
/// handles may remain open elsewhere. Caller-supplied TLS config owns verification policy.
#[allow(non_camel_case_types)]
pub async fn upgradeTls<stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    transport: stream,
    serverName: &str,
    config: Arc<ClientConfig>,
    timeout: Duration,
) -> io::Result<TlsStream<stream>> {
    clientHandshake(async { Ok(transport) }, serverName, config, timeout).await
}
#[allow(non_camel_case_types)]
async fn clientHandshake<stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    transport: impl std::future::Future<Output = io::Result<stream>>,
    serverName: &str,
    config: Arc<ClientConfig>,
    timeout: Duration,
) -> io::Result<TlsStream<stream>> {
    let started = Instant::now();
    if timeout.is_zero() || serverName.is_empty() || serverName.len() > 255 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TLS needs a nonzero timeout and bounded server identity",
        ));
    }
    let deadline = started.checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "TLS deadline is not representable",
        )
    })?;
    let name = ServerName::try_from(serverName.to_owned())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    if Instant::now() >= deadline {
        return Err(expired());
    }
    let stream = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), async {
        let socket = transport.await?;
        TlsConnector::from(config).connect(name, socket).await
    })
    .await
    .map_err(|_| expired())??;
    if Instant::now() >= deadline {
        return Err(expired());
    }
    Ok(stream)
}

/// Completes a server handshake on an already connected async byte stream.
/// The caller supplies certificates, client-authentication policy and ALPN in ServerConfig.
/// Does not bind, accept TCP connections, load keys or start background tasks.
/// Takes ownership: invalid input, failure, timeout or cancellation drops the transport value.
/// External borrowed/shared handles may remain open; preserve unread bytes in buffered transports.
/// The cooperative deadline covers the handshake only; synchronous crypto/callbacks can return late.
/// Subsequent stream I/O and application authorization require their own limits and policy.
#[allow(non_camel_case_types)]
pub async fn acceptTls<stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    socket: stream,
    config: Arc<rustls::ServerConfig>,
    timeout: Duration,
) -> io::Result<tokio_rustls::server::TlsStream<stream>> {
    let started = Instant::now();
    if timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TLS timeout must be nonzero",
        ));
    }
    let deadline = started.checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "TLS deadline is not representable",
        )
    })?;
    if Instant::now() >= deadline {
        return Err(expired());
    }
    let stream = tokio::time::timeout_at(
        tokio::time::Instant::from_std(deadline),
        tokio_rustls::TlsAcceptor::from(config).accept(socket),
    )
    .await
    .map_err(|_| expired())??;
    if Instant::now() >= deadline {
        return Err(expired());
    }
    Ok(stream)
}
