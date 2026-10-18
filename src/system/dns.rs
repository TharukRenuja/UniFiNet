//! System name resolution, not DNS server configuration or a raw DNS client.
#![allow(non_snake_case)]

use std::{
    io,
    net::{SocketAddr, ToSocketAddrs},
};

/// Resolves a host name or IP literal with the supplied port through the OS resolver.
///
/// Address order and duplicates are preserved. Errors retain std::io::Error details.
/// This call can block and host-name resolution may contact configured name services.
/// It does not connect to the returned addresses, change DNS settings or promise a
/// deadline/cancellation mechanism. Do not run it on a GUI event thread.
pub fn resolveHost(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    if host.is_empty() || host.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Host must be nonempty and contain no NUL",
        ));
    }
    // shortcut: OS resolution has no portable deadline; use a cancellable resolver when required.
    (host, port).to_socket_addrs().map(Iterator::collect)
}
