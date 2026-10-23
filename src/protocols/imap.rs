//! IMAP over explicit verified TLS; authentication and commands remain caller-controlled.
#![allow(non_snake_case)]
use crate::protocols::tls::{self, TlsStream, rustls::ClientConfig};
pub use async_imap;
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::net::TcpStream;
/// Establishes numeric TCP plus TLS and constructs an unauthenticated native IMAP client.
/// The deadline covers TCP/TLS only. Read/validate the greeting before login; each later
/// operation needs a separate deadline. No credentials, retries or plaintext fallback.
/// Caller-supplied TLS config owns verification policy. Native parser buffers may reach
/// 512 MiB per response, not a small memory limit; bound workload/resource use externally.
/// Never log native trace output, errors or responses containing credentials/mail data.
/// Cancellation after a command is sent cannot undo its server-side effects.
pub async fn connectImapTls(
    address: SocketAddr,
    serverName: &str,
    config: Arc<ClientConfig>,
    timeout: Duration,
) -> io::Result<async_imap::Client<TlsStream<TcpStream>>> {
    Ok(async_imap::Client::new(
        tls::connectTls(address, serverName, config, timeout).await?,
    ))
}
