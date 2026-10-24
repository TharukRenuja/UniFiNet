//! Explicit SFTP subsystem initialization on an already authenticated owned SSH connection.
#![allow(non_snake_case, non_camel_case_types)]
use crate::protocols::ssh::{russh, sshConnection};
pub use russh_sftp;
use std::{
    io,
    time::{Duration, Instant},
};
/// Keep this owner alive while using native files/requests; dropping it shuts down its SSH
/// socket even when native file handles retain SFTP session references. No task join guarantee.
pub struct sftpConnection {
    pub session: russh_sftp::client::SftpSession,
    connection: sshConnection,
}
impl sftpConnection {
    /// Shuts down the owning SSH socket, invalidating every channel/file on that connection.
    pub fn close(&self) -> io::Result<()> {
        self.connection.close()
    }
}
/// Consumes an SSH connection that the caller has explicitly authenticated.
/// One cooperative deadline covers channel creation, subsystem acknowledgement and SFTP init.
/// No file/directory is read, created or changed. Failure/cancellation drops the SSH owner.
/// Native defaults limit packets/requests but its outgoing queue is not an aggregate memory
/// bound. Bound later operation concurrency, file sizes and deadlines separately. Timed-out
/// file writes may have already changed the remote filesystem; never retry them blindly.
pub async fn startSftp(connection: sshConnection, timeout: Duration) -> io::Result<sftpConnection> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "SFTP deadline must be positive and representable",
            )
        })?;
    let expired = || io::Error::new(io::ErrorKind::TimedOut, "SFTP setup deadline expired");
    if Instant::now() >= deadline {
        return Err(expired());
    }
    let result = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), async {
        let mut channel = connection
            .handle
            .channel_open_session()
            .await
            .map_err(io::Error::other)?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(io::Error::other)?;
        loop {
            match channel.wait().await {
                Some(russh::ChannelMsg::Success) => break,
                Some(russh::ChannelMsg::WindowAdjusted { .. }) => (),
                Some(russh::ChannelMsg::Failure) => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "SFTP subsystem request denied",
                    ));
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Unexpected SFTP subsystem response",
                    ));
                }
            }
        }
        let session = russh_sftp::client::SftpSession::new(channel.into_stream())
            .await
            .map_err(io::Error::other)?;
        Ok(sftpConnection {
            session,
            connection,
        })
    })
    .await
    .map_err(|_| expired())?;
    if Instant::now() >= deadline {
        return Err(expired());
    }
    result
}
