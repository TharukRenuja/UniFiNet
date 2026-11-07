#![cfg(feature = "sftp")]
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use unifinet::protocols::{
    sftp::{
        russh_sftp::{self, protocol::*},
        startSftp,
    },
    ssh::{connectSsh, russh, sshConnection},
};
struct memoryFile {
    data: Arc<Mutex<Vec<u8>>>,
    closes: Arc<AtomicUsize>,
}
fn ok(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: String::new(),
        language_tag: String::new(),
    }
}
impl russh_sftp::server::Handler for memoryFile {
    type Error = StatusCode;
    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }
    async fn open(
        &mut self,
        id: u32,
        path: String,
        flags: OpenFlags,
        _: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        if path != "/fixture" {
            return Err(StatusCode::NoSuchFile);
        }
        if flags.contains(OpenFlags::TRUNCATE) {
            self.data.lock().unwrap().clear();
        }
        Ok(Handle {
            id,
            handle: "fixture".into(),
        })
    }
    async fn read(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        length: u32,
    ) -> Result<Data, Self::Error> {
        if handle != "fixture" {
            return Err(StatusCode::Failure);
        }
        let data = self.data.lock().unwrap();
        let start = usize::try_from(offset).map_err(|_| StatusCode::Failure)?;
        if start >= data.len() {
            return Err(StatusCode::Eof);
        }
        let end = start.saturating_add(length as usize).min(data.len());
        Ok(Data {
            id,
            data: data[start..end].to_vec(),
        })
    }
    async fn write(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        bytes: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let start = usize::try_from(offset).map_err(|_| StatusCode::Failure)?;
        let end = start
            .checked_add(bytes.len())
            .filter(|end| *end <= 4096)
            .ok_or(StatusCode::Failure)?;
        if handle != "fixture" {
            return Err(StatusCode::Failure);
        }
        let mut data = self.data.lock().unwrap();
        let size = data.len().max(end);
        data.resize(size, 0);
        data[start..end].copy_from_slice(&bytes);
        Ok(ok(id))
    }
    async fn close(&mut self, id: u32, handle: String) -> Result<Status, Self::Error> {
        if handle != "fixture" {
            return Err(StatusCode::Failure);
        }
        self.closes.fetch_add(1, Ordering::SeqCst);
        Ok(ok(id))
    }
}
struct sshServer {
    channels: HashMap<russh::ChannelId, russh::Channel<russh::server::Msg>>,
    mode: u8,
    data: Arc<Mutex<Vec<u8>>>,
    closes: Arc<AtomicUsize>,
}
impl russh::server::Handler for sshServer {
    type Error = russh::Error;
    async fn auth_none(&mut self, _: &str) -> Result<russh::server::Auth, Self::Error> {
        Ok(russh::server::Auth::Accept)
    }
    async fn channel_open_session(
        &mut self,
        channel: russh::Channel<russh::server::Msg>,
        reply: russh::server::ChannelOpenHandle,
        _: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }
    async fn subsystem_request(
        &mut self,
        id: russh::ChannelId,
        name: &str,
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        assert_eq!(name, "sftp");
        if self.mode == 0 {
            session.channel_failure(id)?;
            return Ok(());
        }
        session.channel_success(id)?;
        if self.mode == 4 {
            session.data(id, u32::MAX.to_be_bytes().to_vec())?;
        }
        if self.mode == 2 {
            let channel = self.channels.remove(&id).unwrap();
            russh_sftp::server::run(
                channel.into_stream(),
                memoryFile {
                    data: self.data.clone(),
                    closes: self.closes.clone(),
                },
            )
            .await;
        }
        Ok(())
    }
}
async fn fixture(
    mode: u8,
    data: Arc<Mutex<Vec<u8>>>,
    closes: Arc<AtomicUsize>,
) -> (sshConnection, tokio::task::JoinHandle<()>) {
    use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
    let key = russh::keys::PrivateKey::new(
        KeypairData::Ed25519(Ed25519Keypair::from_seed(&[9; 32])),
        "disposable fixture",
    )
    .unwrap();
    let trusted = key.public_key().clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let config = russh::server::Config {
            keys: vec![key],
            inactivity_timeout: Some(Duration::from_secs(3)),
            ..Default::default()
        };
        let session = russh::server::run_stream(
            Arc::new(config),
            stream,
            sshServer {
                channels: HashMap::new(),
                mode,
                data,
                closes,
            },
        )
        .await
        .unwrap();
        let _ = session.await;
    });
    let mut connection = connectSsh(address, trusted, Duration::from_secs(2))
        .await
        .unwrap();
    assert!(
        connection
            .handle
            .authenticate_none("fixture")
            .await
            .unwrap()
            .success()
    );
    (connection, peer)
}
fn run(task: impl std::future::Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(8), task)
                .await
                .unwrap();
        });
}
#[test]
fn binaryRoundtripExplicitFileCloseAndOwnerCleanup() {
    run(async {
        let data = Arc::new(Mutex::new(Vec::new()));
        let closes = Arc::new(AtomicUsize::new(0));
        let (connection, peer) = fixture(2, data.clone(), closes.clone()).await;
        let sftp = startSftp(connection, Duration::from_secs(2)).await.unwrap();
        let payload: Vec<u8> = (0..1024).map(|value| (value % 256) as u8).collect();
        sftp.session.write("/fixture", &payload).await.unwrap();
        let mut file = sftp.session.open("/fixture").await.unwrap().take(1025);
        let mut output = Vec::new();
        file.read_to_end(&mut output).await.unwrap();
        file.into_inner().close().await.unwrap();
        assert_eq!(output, payload);
        assert_eq!(*data.lock().unwrap(), payload);
        assert_eq!(closes.load(Ordering::SeqCst), 2);
        assert!(sftp.session.open("/missing").await.is_err());
        sftp.close().unwrap();
        drop(sftp);
        tokio::time::timeout(Duration::from_secs(2), peer)
            .await
            .unwrap()
            .unwrap();
    });
}
#[test]
fn subsystemDenialTimeoutAndCancellationReleaseSshOwner() {
    run(async {
        for mode in [0, 1, 3] {
            let (connection, peer) = fixture(
                mode,
                Arc::new(Mutex::new(Vec::new())),
                Arc::new(AtomicUsize::new(0)),
            )
            .await;
            let operation = startSftp(
                connection,
                if mode == 3 {
                    Duration::from_secs(2)
                } else {
                    Duration::from_millis(100)
                },
            );
            if mode == 3 {
                assert!(
                    tokio::time::timeout(Duration::from_millis(100), operation)
                        .await
                        .is_err()
                );
            } else {
                let error = operation.await.err().expect("Unexpected subsystem success");
                assert_eq!(
                    error.kind(),
                    if mode == 0 {
                        std::io::ErrorKind::PermissionDenied
                    } else {
                        std::io::ErrorKind::TimedOut
                    }
                );
            }
            tokio::time::timeout(Duration::from_secs(2), peer)
                .await
                .unwrap()
                .unwrap();
        }
    });
}

#[test]
fn oversizedPacketHeaderFailsWithoutWaitingForBody() {
    run(async {
        let (connection, peer) = fixture(
            4,
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        )
        .await;
        let error = startSftp(connection, Duration::from_secs(2))
            .await
            .err()
            .expect("Oversized header accepted");
        assert_eq!(error.kind(), std::io::ErrorKind::Other);
        assert!(
            error
                .get_ref()
                .unwrap()
                .is::<russh_sftp::client::error::Error>()
        );
        tokio::time::timeout(Duration::from_secs(2), peer)
            .await
            .unwrap()
            .unwrap();
    });
}

#[test]
fn reconnectAndSeekResumeDownloadsAndUploads() {
    run(async {
        let payload: Vec<u8> = (0..1024).map(|value| (value % 251) as u8).collect();
        let data = Arc::new(Mutex::new(payload.clone()));
        let closes = Arc::new(AtomicUsize::new(0));
        let (connection, peer) = fixture(2, data.clone(), closes.clone()).await;
        let sftp = startSftp(connection, Duration::from_secs(2)).await.unwrap();
        let mut file = sftp.session.open("/fixture").await.unwrap();
        let mut output = vec![0; 137];
        file.read_exact(&mut output).await.unwrap();
        file.close().await.unwrap();
        sftp.close().unwrap();
        drop(sftp);
        tokio::time::timeout(Duration::from_secs(2), peer)
            .await
            .unwrap()
            .unwrap();

        let (connection, peer) = fixture(2, data.clone(), closes.clone()).await;
        let sftp = startSftp(connection, Duration::from_secs(2)).await.unwrap();
        let mut file = sftp.session.open("/fixture").await.unwrap();
        assert_eq!(file.seek(std::io::SeekFrom::Start(137)).await.unwrap(), 137);
        let mut tail = file.take(888);
        tail.read_to_end(&mut output).await.unwrap();
        tail.into_inner().close().await.unwrap();
        assert_eq!(output, payload);
        assert_eq!(*data.lock().unwrap(), payload);
        sftp.close().unwrap();
        drop(sftp);
        tokio::time::timeout(Duration::from_secs(2), peer)
            .await
            .unwrap()
            .unwrap();

        data.lock().unwrap().truncate(137);
        let (connection, peer) = fixture(2, data.clone(), closes.clone()).await;
        let sftp = startSftp(connection, Duration::from_secs(2)).await.unwrap();
        let mut file = sftp
            .session
            .open_with_flags("/fixture", OpenFlags::WRITE)
            .await
            .unwrap();
        assert_eq!(file.seek(std::io::SeekFrom::Start(137)).await.unwrap(), 137);
        file.write_all(&payload[137..]).await.unwrap();
        file.flush().await.unwrap();
        file.close().await.unwrap();
        assert_eq!(*data.lock().unwrap(), payload);
        assert_eq!(closes.load(Ordering::SeqCst), 3);
        sftp.close().unwrap();
        drop(sftp);
        tokio::time::timeout(Duration::from_secs(2), peer)
            .await
            .unwrap()
            .unwrap();
    });
}
