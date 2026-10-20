//! HTTP/3 over explicitly authenticated QUIC connections, without global compiler flags.
#![allow(non_snake_case, non_camel_case_types)]
use crate::protocols::quic::quinn;
use std::{
    io,
    sync::Arc,
    time::{Duration, Instant},
};
pub use {bytes, h3, h3_quinn, http};
pub type clientConnection = h3::client::Connection<h3_quinn::Connection, bytes::Bytes>;
pub type requestSender = h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>;
pub type serverConnection = h3::server::Connection<h3_quinn::Connection, bytes::Bytes>;
/// System-verifying client configuration advertising only the standardized h3 ALPN.
/// Trust initialization can block; configure transport policy separately using native Quinn APIs.
pub fn createClientConfig() -> io::Result<quinn::ClientConfig> {
    let mut tls = crate::protocols::tls::createTlsConfig()?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
    Ok(quinn::ClientConfig::new(Arc::new(crypto)))
}
fn deadline(
    connection: &quinn::Connection,
    maxFieldBytes: u64,
    timeout: Duration,
) -> io::Result<Instant> {
    if timeout.is_zero() || maxFieldBytes == 0 || maxFieldBytes > quinn::VarInt::MAX.into_inner() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HTTP3 requires a nonzero timeout and valid field-section limit",
        ));
    }
    let until = Instant::now().checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "HTTP3 deadline is not representable",
        )
    })?;
    let negotiated = connection
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok());
    if negotiated
        .as_ref()
        .and_then(|data| data.protocol.as_deref())
        != Some(b"h3")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HTTP3 requires negotiated h3 ALPN",
        ));
    }
    Ok(until)
}
fn expired() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "HTTP3 initialization deadline expired",
    )
}
/// Creates native client driver/request handles on an established h3 connection.
/// Caller must continuously poll driver.poll_close and own task cancellation/shutdown.
/// Header field-section budget is protocol-accounted size, not transport/QPACK/total memory.
/// Request bodies, status policy, authority/identity binding and deadlines remain caller-owned.
/// Consumes the connection handle; failure/cancellation can leave native closing/draining work.
pub async fn openClient(
    connection: quinn::Connection,
    maxFieldBytes: u64,
    timeout: Duration,
) -> io::Result<(clientConnection, requestSender)> {
    let until = deadline(&connection, maxFieldBytes, timeout)?;
    let handles = tokio::time::timeout_at(
        tokio::time::Instant::from_std(until),
        h3::client::builder()
            .max_field_section_size(maxFieldBytes)
            .build(h3_quinn::Connection::new(connection)),
    )
    .await
    .map_err(|_| expired())?
    .map_err(io::Error::other)?;
    if Instant::now() >= until {
        return Err(expired());
    }
    Ok(handles)
}
/// Creates a native server connection; caller must drive accept/request handling and enforce
/// body/concurrency/authorization limits. Does not listen or supply server TLS/ALPN policy.
pub async fn openServer(
    connection: quinn::Connection,
    maxFieldBytes: u64,
    timeout: Duration,
) -> io::Result<serverConnection> {
    let until = deadline(&connection, maxFieldBytes, timeout)?;
    let server = tokio::time::timeout_at(
        tokio::time::Instant::from_std(until),
        h3::server::builder()
            .max_field_section_size(maxFieldBytes)
            .build(h3_quinn::Connection::new(connection)),
    )
    .await
    .map_err(|_| expired())?
    .map_err(io::Error::other)?;
    if Instant::now() >= until {
        return Err(expired());
    }
    Ok(server)
}
