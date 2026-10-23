//! Explicit encrypted SMTP transport composition; message sending remains caller-controlled.
#![allow(non_snake_case)]
pub use lettre;
use lettre::{
    AsyncSmtpTransport, Tokio1Executor,
    transport::smtp::{authentication::Credentials, client::Tls},
};
use std::{
    io,
    time::{Duration, Instant},
};
/// Build a caller-runtime SMTP transport with implicit TLS or mandatory STARTTLS.
/// Opportunistic/plaintext modes are rejected, including when no credentials are provided.
/// Native TLS parameters must use the server host as server identity. Custom trust and any
/// dangerous native verifier overrides remain the caller's responsibility.
/// No connection/mail is sent by this constructor. Native timeout is per operation, not a
/// whole-message deadline; cancellation after submission cannot prove a message was unsent.
/// Do not log credentials, envelopes, message bytes or native transport Debug output.
pub fn createSmtpClient(
    host: &str,
    port: u16,
    timeout: Duration,
    tls: Tls,
    credentials: Option<Credentials>,
) -> io::Result<AsyncSmtpTransport<Tokio1Executor>> {
    if host.is_empty()
        || host.len() > 253
        || host
            .chars()
            .any(|value| value.is_whitespace() || value.is_control())
        || port == 0
        || timeout.is_zero()
        || Instant::now().checked_add(timeout).is_none()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid SMTP host, port or timeout",
        ));
    }
    let parameters = match &tls {
        Tls::Wrapper(parameters) | Tls::Required(parameters) => parameters,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SMTP requires implicit TLS or mandatory STARTTLS",
            ));
        }
    };
    if parameters.domain() != host {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SMTP TLS identity must match the connection host",
        ));
    }
    let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host)
        .port(port)
        .timeout(Some(timeout))
        .tls(tls);
    if let Some(credentials) = credentials {
        builder = builder.credentials(credentials);
    }
    Ok(builder.build())
}
