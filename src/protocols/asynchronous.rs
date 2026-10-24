//! Numeric TCP/UDP setup on a caller-owned Tokio runtime, with no background tasks.
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    future::Future,
    io,
    net::SocketAddr,
    time::{Duration, Instant},
};
pub use tokio::{io as nativeIo, net};
async fn bounded<valueType>(
    timeout: Duration,
    operation: impl Future<Output = io::Result<valueType>>,
) -> io::Result<valueType> {
    if timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Transport timeout must be nonzero",
        ));
    }
    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Transport deadline is not representable",
        )
    })?;
    let expired = || io::Error::new(io::ErrorKind::TimedOut, "Transport setup deadline expired");
    if Instant::now() >= deadline {
        return Err(expired());
    }
    let result = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), operation).await;
    if Instant::now() >= deadline {
        return Err(expired());
    }
    result.map_err(|_| expired())?
}
/// Connects one numeric TCP endpoint. No DNS, TLS, retries or application payload.
/// Requires Tokio I/O/time drivers. Timeout starts on poll, is cooperative, and rejects
/// late completion. Dropping this future releases its attempt but cannot retract packets.
/// Returned stream I/O has no installed deadline; caller must bound later operations.
pub async fn connectTcp(address: SocketAddr, timeout: Duration) -> io::Result<net::TcpStream> {
    bounded(timeout, net::TcpStream::connect(address)).await
}
/// Binds a numeric local UDP endpoint; sends no datagram and selects no peer.
/// Same cooperative setup deadline as connectTcp. Binding can be synchronous internally;
/// a runtime stall/native call can delay return. Dropping a returned socket releases it.
/// Later I/O needs caller deadlines/size bounds; UDP receive buffers can truncate datagrams.
pub async fn bindUdp(address: SocketAddr, timeout: Duration) -> io::Result<net::UdpSocket> {
    bounded(timeout, net::UdpSocket::bind(address)).await
}
/// Binds one numeric TCP listener with a cooperative setup deadline.
/// Native bind/listen permissions and errors are retained; no accept loop or task is started.
/// Binding may complete synchronously and return late; late listeners are dropped.
/// Caller chooses the interface exposure and must separately bound/authenticate accepted peers.
pub async fn bindTcp(address: SocketAddr, timeout: Duration) -> io::Result<net::TcpListener> {
    bounded(timeout, net::TcpListener::bind(address)).await
}
/// Accepts one TCP connection from a caller-owned listener with a cooperative deadline.
/// Cancelling or expiring this wait preserves the listener; pending connections belong
/// to its native backlog. A late accepted stream is dropped rather than returned.
/// Does not bind, authenticate, retry errors, spawn tasks, or bound subsequent stream I/O.
pub async fn acceptTcp(
    listener: &net::TcpListener,
    timeout: Duration,
) -> io::Result<(net::TcpStream, SocketAddr)> {
    bounded(timeout, listener.accept()).await
}

/// Binds an explicit numeric local UDP endpoint and selects one numeric peer.
/// One cooperative setup deadline covers both operations; failure/cancellation drops the
/// owned socket. Sends no datagram and proves no peer reachability or authentication.
/// Peer selection follows native UDP filtering semantics, not a TCP-like session.
/// Returned native socket operations need caller deadlines and datagram-size limits.
pub async fn connectUdp(
    localAddress: SocketAddr,
    peerAddress: SocketAddr,
    timeout: Duration,
) -> io::Result<net::UdpSocket> {
    bounded(timeout, async {
        let socket = net::UdpSocket::bind(localAddress).await?;
        socket.connect(peerAddress).await?;
        Ok(socket)
    })
    .await
}
