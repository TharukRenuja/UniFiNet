//! UDP sockets. Connecting a UDP peer does not establish a TCP-like session.
#![allow(non_snake_case)]

pub use std::net::UdpSocket;
use std::{io, net::SocketAddr, time::Duration};

/// Binds a local UDP socket with explicit per-operation read/write timeouts.
/// No datagram is sent. Binding address/port permissions and errors remain native.
pub fn bindUdp(address: SocketAddr, timeout: Duration) -> io::Result<UdpSocket> {
    if timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDP timeout must be nonzero",
        ));
    }
    let socket = UdpSocket::bind(address)?;
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;
    Ok(socket)
}
