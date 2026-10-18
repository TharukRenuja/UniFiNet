//! HTTP/HTTPS through reqwest. Native APIs, errors and TLS validation are preserved.
#![allow(non_snake_case)]

pub use reqwest::*;
use std::time::Duration;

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
