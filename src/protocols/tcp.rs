//! Blocking TCP sockets with explicit per-operation deadlines.
#![allow(non_snake_case)]

pub use std::net::{Shutdown, TcpListener, TcpStream};
use std::{io, net::SocketAddr, time::Duration};

/// Connects to a numeric socket address and sets read/write timeouts.
///
/// The timeout applies separately to connection establishment and each blocking I/O
/// operation, not to an entire exchange. DNS lookup is deliberately separate.
pub fn connectTcp(address: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    if timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP timeout must be nonzero",
        ));
    }
    let stream = TcpStream::connect_timeout(&address, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    Ok(stream)
}
