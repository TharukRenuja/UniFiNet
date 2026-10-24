//! SSH key exchange with explicit host-key trust; authentication remains caller-controlled.
#![allow(non_snake_case, non_camel_case_types)]
pub use russh;
use russh::{
    client,
    keys::{PublicKey, PublicKeyOrCertificate},
};
use std::{
    io,
    net::{Shutdown, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::net::TcpStream;

/// The connector's fixed host-key/unsolicited-channel policy. No user callbacks are invoked.
pub struct sshHandler {
    trustedKey: PublicKey,
}
macro_rules! rejectOpen {
    ($name:ident $(, $argument:ident: $kind:ty)*) => {
        async fn $name(&mut self, channel: russh::Channel<client::Msg>, $($argument: $kind,)* reply: client::ChannelOpenHandle, session: &mut client::Session) -> Result<(), Self::Error> {
            let _ = (channel, $($argument,)* session);
            reply.reject(russh::ChannelOpenFailure::AdministrativelyProhibited).await;
            Ok(())
        }
    };
}
impl client::Handler for sshHandler {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(
            matches!(key, PublicKeyOrCertificate::PublicKey { key, .. } if key.key_data() == self.trustedKey.key_data()),
        )
    }
    rejectOpen!(server_channel_open_agent_forward);
    rejectOpen!(server_channel_open_session);
    rejectOpen!(server_channel_open_forwarded_tcpip, connectedAddress: &str, connectedPort: u32, originatorAddress: &str, originatorPort: u32);
    rejectOpen!(server_channel_open_forwarded_streamlocal, socketPath: &str);
    rejectOpen!(server_channel_open_direct_tcpip, host: &str, port: u32, originatorAddress: &str, originatorPort: u32);
    rejectOpen!(server_channel_open_direct_streamlocal, socketPath: &str);
    rejectOpen!(server_channel_open_x11, originatorAddress: &str, originatorPort: u32);
}
struct socketGuard(std::net::TcpStream);
impl Drop for socketGuard {
    fn drop(&mut self) {
        let _ = self.0.shutdown(Shutdown::Both);
    }
}
/// Native session and its owned shutdown guard. No credentials or shell are loaded automatically.
/// Keep this owner alive while using native channels. Drop requests socket shutdown; it does
/// not synchronously join library tasks. Native APIs can perform remote actions: bound them
/// separately and do not log credentials, keys, banners, command output or native debug data.
pub struct sshConnection {
    pub handle: client::Handle<sshHandler>,
    control: socketGuard,
}
impl sshConnection {
    /// Shuts down this connection's socket in both directions; does not await native task exit.
    pub fn close(&self) -> io::Result<()> {
        self.control.0.shutdown(Shutdown::Both)
    }
}
/// Connects a numeric TCP endpoint and completes SSH key exchange with one exact trusted key.
/// Certificates and all server-initiated channel opens are rejected; no known_hosts/agent/
/// private-key files, login, commands, forwarding requests or retries are used.
/// A positive cooperative deadline covers TCP/identification/key exchange. Failed/cancelled
/// setup shuts down the owned socket, including after Russh starts its internal session task.
/// Native task quiescence is scheduled, not a joined completion guarantee. Later operations
/// have native buffering and require their own deadlines/limits and authorization.
pub async fn connectSsh(
    address: SocketAddr,
    trustedKey: PublicKey,
    timeout: Duration,
) -> io::Result<sshConnection> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "SSH deadline must be positive and representable",
            )
        })?;
    let expired = || io::Error::new(io::ErrorKind::TimedOut, "SSH setup deadline expired");
    if Instant::now() >= deadline {
        return Err(expired());
    }
    let result = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), async {
        let stream = TcpStream::connect(address).await?.into_std()?;
        let control = socketGuard(stream.try_clone()?);
        let stream = TcpStream::from_std(stream)?;
        let handle = client::connect_stream(
            Arc::new(client::Config::default()),
            stream,
            sshHandler { trustedKey },
        )
        .await
        .map_err(io::Error::other)?;
        Ok(sshConnection { handle, control })
    })
    .await
    .map_err(|_| expired())?;
    if Instant::now() >= deadline {
        return Err(expired());
    }
    result
}
