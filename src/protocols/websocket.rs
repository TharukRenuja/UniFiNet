//! WebSocket through tungstenite, including native-root TLS for wss URLs.
#![allow(non_snake_case)]

pub use tungstenite::*;

/// Resource limits for sessions created with the native config-aware APIs.
/// I/O deadlines remain a property of the underlying stream/connection path.
pub fn boundedConfig() -> protocol::WebSocketConfig {
    protocol::WebSocketConfig::default()
        .max_message_size(Some(4 * 1024 * 1024))
        .max_frame_size(Some(1024 * 1024))
        .max_write_buffer_size(4 * 1024 * 1024)
}

/// Performs a blocking TLS/WebSocket upgrade on an already connected TCP socket.
/// Requires a wss request and caller-created TLS config with its explicit crypto/trust policy.
/// The native connector supplies the URI hostname to TLS; config owns verification policy.
/// No default/global crypto provider is selected.
/// Accepts absent or HTTP/1.1-only ALPN; HTTP/2/3 extended CONNECT is not this protocol.
/// Uses boundedConfig and sets nonzero per-read/per-write timeouts, retained after success.
/// This is not a whole-handshake deadline: crypto, scheduling and repeated reads can return late.
/// Requires a worker and a blocking socket. Interrupted handshakes drop partial state instead
/// of exposing a resumable connection. Errors release owned resources, not other socket clones.
/// Does not dial, resolve, redirect, retry or authorize application messages.
#[cfg(feature = "tls")]
pub fn openSecureClient(
    request: impl client::IntoClientRequest,
    stream: std::net::TcpStream,
    config: std::sync::Arc<crate::protocols::tls::rustls::ClientConfig>,
    timeout: std::time::Duration,
) -> std::io::Result<(
    WebSocket<stream::MaybeTlsStream<std::net::TcpStream>>,
    handshake::client::Response,
)> {
    use std::io;
    if timeout.is_zero() || std::time::Instant::now().checked_add(timeout).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Secure WebSocket timeout must be nonzero and representable",
        ));
    }
    let request = request
        .into_client_request()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    if request.uri().scheme_str() != Some("wss") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Secure WebSocket requires a wss request",
        ));
    }
    if config
        .alpn_protocols
        .iter()
        .any(|protocol| protocol != b"http/1.1")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "WebSocket upgrade requires absent or HTTP/1.1-only ALPN",
        ));
    }
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    match client_tls_with_config(
        request,
        stream,
        Some(boundedConfig()),
        Some(Connector::Rustls(config)),
    ) {
        Ok(connection) => Ok(connection),
        Err(HandshakeError::Failure(error)) => {
            let kind = match &error {
                Error::Io(error) => error.kind(),
                _ => io::ErrorKind::Other,
            };
            Err(io::Error::new(kind, error))
        }
        Err(HandshakeError::Interrupted(_)) => Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "Secure WebSocket handshake interrupted; partial stream released",
        )),
    }
}

/// Async handshakes on caller-owned connected streams. Transport authentication,
/// server header policy, later message deadlines and application authorization stay explicit.
#[cfg(feature = "websocketAsync")]
pub mod asynchronous {
    #![allow(non_camel_case_types)]
    pub use futures_util;
    use std::{
        future::Future,
        io,
        time::{Duration, Instant},
    };
    use tokio::io::{AsyncRead, AsyncWrite};
    pub use tokio_tungstenite::*;
    use tungstenite::{
        client::IntoClientRequest,
        handshake::{client::Response, server::Callback},
    };

    async fn handshake<valueType>(
        timeout: Duration,
        operation: impl Future<Output = tungstenite::Result<valueType>>,
    ) -> io::Result<valueType> {
        let started = Instant::now();
        if timeout.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WebSocket handshake timeout must be nonzero",
            ));
        }
        let deadline = started.checked_add(timeout).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "WebSocket handshake deadline is not representable",
            )
        })?;
        let expired = || {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "WebSocket handshake deadline expired",
            )
        };
        if Instant::now() >= deadline {
            return Err(expired());
        }
        let result =
            tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), operation).await;
        if Instant::now() >= deadline {
            return Err(expired());
        }
        result.map_err(|_| expired())?.map_err(io::Error::other)
    }

    /// Performs one client upgrade with boundedConfig, without dialing, DNS or redirects.
    /// A wss URI does not create TLS: supply an authenticated TLS stream and match its
    /// verified identity to the request authority. No implicit proxy/TLS fallback occurs.
    /// Owns the stream: error/timeout/future cancellation drops it; sent bytes cannot be undone.
    /// Handshake deadline is cooperative and does not bound later messages or total memory.
    pub async fn openClient<streamType: AsyncRead + AsyncWrite + Unpin>(
        request: impl IntoClientRequest + Unpin,
        stream: streamType,
        timeout: Duration,
    ) -> io::Result<(WebSocketStream<streamType>, Response)> {
        handshake(
            timeout,
            client_async_with_config(request, stream, Some(super::boundedConfig())),
        )
        .await
    }

    /// Performs one server upgrade with explicit native header callback and boundedConfig.
    /// Callback must enforce the application's Origin/authorization/subprotocol policy.
    /// It should validate headers, not apply privileged actions.
    /// Passing native NoCallback explicitly chooses no header policy. This does not bind,
    /// accept TCP, add TLS, spawn tasks, or authorize subsequent messages.
    /// Synchronous callback/crypto/runtime stalls can return late; invalid/failed/cancelled
    /// handshake releases the owned stream, without retracting a peer-observed response.
    pub async fn openServer<streamType: AsyncRead + AsyncWrite + Unpin>(
        stream: streamType,
        callback: impl Callback + Unpin,
        timeout: Duration,
    ) -> io::Result<WebSocketStream<streamType>> {
        handshake(
            timeout,
            accept_hdr_async_with_config(stream, callback, Some(super::boundedConfig())),
        )
        .await
    }
}
