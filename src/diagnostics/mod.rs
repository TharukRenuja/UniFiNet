//! Explicit active checks. Importing this module sends no traffic.
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    io,
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};

/// A single connection attempt, including failure timing and the original I/O error.
/// A successful handshake does not establish application health or internet access.
#[derive(Debug)]
pub struct tcpProbe {
    pub target: SocketAddr,
    pub elapsed: Duration,
    /// On success, the local endpoint chosen for this connection.
    pub connection: io::Result<SocketAddr>,
}

/// Attempts one TCP handshake with a numeric endpoint, then drops the connection.
/// No DNS lookup, retries, application data or background task is started.
/// Invalid deadlines fail before connecting; connection failures stay in the report.
/// Blocking native scheduling can make elapsed time exceed the requested timeout.
pub fn probeTcp(target: SocketAddr, timeout: Duration) -> io::Result<tcpProbe> {
    let started = Instant::now();
    if timeout.is_zero() || started.checked_add(timeout).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Probe timeout must be nonzero and representable",
        ));
    }
    let connection =
        TcpStream::connect_timeout(&target, timeout).and_then(|stream| stream.local_addr());
    Ok(tcpProbe {
        target,
        elapsed: started.elapsed(),
        connection,
    })
}
