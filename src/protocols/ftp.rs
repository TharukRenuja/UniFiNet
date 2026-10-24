//! Mandatory explicit FTPS setup. Authentication and transfers remain caller-controlled.
#![allow(non_snake_case)]
use crate::protocols::tls::{
    rustls::{ClientConfig, pki_types::ServerName},
    tokio_rustls::TlsConnector,
};
use std::{
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
pub use suppaftp;
use suppaftp::tokio::{AsyncRustlsConnector, AsyncRustlsFtpStream};
/// Connects numerically, reads the greeting, requires AUTH TLS and verified TLS, and requires
/// PBSZ0/PROT Private. The positive cooperative deadline spans the entire setup exchange.
/// PASV data IPs initially use the control peer. Native overrides can change this policy.
/// No login/file operation/active listener/DNS/retry or plaintext fallback is performed.
/// After explicit native login, select FileType::Binary before binary transfers.
/// Caller-supplied TLS config owns verification policy. Later commands/transfers need their
/// own deadlines/limits; interrupted writes may already have changed remote state.
/// Native TRACE logs include command text/passwords: exclude the suppaftp target from trace
/// logging. Do not enable its no-log feature, which suppresses unrelated log consumers too.
pub async fn connectFtps(
    address: SocketAddr,
    serverName: &str,
    config: Arc<ClientConfig>,
    timeout: Duration,
) -> io::Result<AsyncRustlsFtpStream> {
    if serverName.is_empty()
        || serverName.len() > 255
        || ServerName::try_from(serverName.to_owned()).is_err()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "FTPS requires a bounded valid TLS server identity",
        ));
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "FTPS deadline must be positive and representable",
            )
        })?;
    let expired = || io::Error::new(io::ErrorKind::TimedOut, "FTPS setup deadline expired");
    if Instant::now() >= deadline {
        return Err(expired());
    }
    let result = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), async {
        let socket = tokio::net::TcpStream::connect(address).await?;
        let client = AsyncRustlsFtpStream::connect_with_stream(socket)
            .await
            .map_err(io::Error::other)?;
        let connector = AsyncRustlsConnector::from(TlsConnector::from(config));
        let mut client = client
            .into_secure(connector, serverName)
            .await
            .map_err(io::Error::other)?;
        client.set_passive_nat_workaround(true);
        Ok(client)
    })
    .await
    .map_err(|_| expired())?;
    if Instant::now() >= deadline {
        return Err(expired());
    }
    result
}
