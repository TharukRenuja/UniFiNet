#![cfg(feature = "ssh")]
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use unifinet::protocols::ssh::{connectSsh, russh};
fn key(seed: u8) -> russh::keys::PrivateKey {
    use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
    russh::keys::PrivateKey::new(
        KeypairData::Ed25519(Ed25519Keypair::from_seed(&[seed; 32])),
        "disposable fixture",
    )
    .unwrap()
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
struct serverHandler(Arc<AtomicUsize>);
impl russh::server::Handler for serverHandler {
    type Error = russh::Error;
    async fn auth_none(&mut self, _: &str) -> Result<russh::server::Auth, Self::Error> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(russh::server::Auth::Accept)
    }
}
#[test]
fn exactHostKeyBeforeAuthenticationAndAgentForwardingDenied() {
    run(async {
        for trusted in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let serverKey = key(7);
            let trustedKey = if trusted {
                serverKey.public_key().clone()
            } else {
                key(8).public_key().clone()
            };
            let count = Arc::new(AtomicUsize::new(0));
            let handler = serverHandler(count.clone());
            let (sender, receiver) = tokio::sync::oneshot::channel();
            let peer = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let config = russh::server::Config {
                    keys: vec![serverKey],
                    inactivity_timeout: Some(Duration::from_secs(3)),
                    ..Default::default()
                };
                let session = russh::server::run_stream(Arc::new(config), stream, handler)
                    .await
                    .unwrap();
                let _ = sender.send(session.handle());
                let _ = session.await;
            });
            let result = connectSsh(address, trustedKey, Duration::from_secs(2)).await;
            assert_eq!(count.load(Ordering::SeqCst), 0);
            if trusted {
                let mut connection = result.ok().expect("Trusted key rejected");
                assert!(
                    connection
                        .handle
                        .authenticate_none("fixture")
                        .await
                        .unwrap()
                        .success()
                );
                assert_eq!(count.load(Ordering::SeqCst), 1);
                assert!(receiver.await.unwrap().channel_open_agent().await.is_err());
                connection.close().unwrap();
                let _ = tokio::time::timeout(Duration::from_secs(2), &mut connection.handle)
                    .await
                    .unwrap();
                drop(connection);
            } else {
                assert!(result.is_err());
            }
            tokio::time::timeout(Duration::from_secs(2), peer)
                .await
                .unwrap()
                .unwrap();
        }
    });
}
#[test]
fn stalledKeyExchangeClosesSocketOnDeadlineAndCancellation() {
    run(async {
        for cancel in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let peer = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                stream
                    .write_all(b"SSH-2.0-unifinetFixture\r\n")
                    .await
                    .unwrap();
                let mut bytes = Vec::new();
                stream.read_to_end(&mut bytes).await.unwrap();
                let end = bytes.windows(2).position(|part| part == b"\r\n").unwrap() + 2;
                assert!(
                    bytes.len() > end,
                    "Fixture must observe key exchange bytes, not identification alone"
                );
            });
            let operation = connectSsh(
                address,
                key(7).public_key().clone(),
                if cancel {
                    Duration::from_secs(2)
                } else {
                    Duration::from_millis(100)
                },
            );
            if cancel {
                assert!(
                    tokio::time::timeout(Duration::from_millis(100), operation)
                        .await
                        .is_err()
                );
            } else {
                assert_eq!(
                    operation.await.err().unwrap().kind(),
                    io::ErrorKind::TimedOut
                );
            }
            tokio::time::timeout(Duration::from_secs(2), peer)
                .await
                .unwrap()
                .unwrap();
        }
        assert_eq!(
            connectSsh(
                "127.0.0.1:1".parse().unwrap(),
                key(7).public_key().clone(),
                Duration::ZERO
            )
            .await
            .err()
            .unwrap()
            .kind(),
            io::ErrorKind::InvalidInput
        );
    });
}
