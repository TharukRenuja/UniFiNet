#![cfg(feature = "imap")]
#![allow(non_snake_case)]
use std::{io, sync::Arc, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use unifinet::protocols::{
    imap::connectImapTls,
    tls::{
        self,
        rustls::{
            self, ClientConfig, RootCertStore, ServerConfig,
            pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
        },
    },
};
fn clientConfig() -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(include_bytes!("fixtures/ca.pem")).unwrap())
        .unwrap();
    ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth()
}
fn serverConfig() -> ServerConfig {
    ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(include_bytes!("fixtures/localhost.pem")).unwrap()],
            PrivateKeyDer::from_pem_slice(include_bytes!("fixtures/localhost-key.pem")).unwrap(),
        )
        .unwrap()
}
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn verifiedTlsLoginAndNoop() {
    runtime().block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let stream = tls::acceptTls(socket, Arc::new(serverConfig()), Duration::from_secs(2))
                .await
                .unwrap();
            let mut stream = BufReader::new(stream);
            stream
                .get_mut()
                .write_all(b"* OK IMAP4rev1 fixture ready\r\n")
                .await
                .unwrap();
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            let (tag, command) = line.split_once(' ').unwrap();
            assert_eq!(command, "LOGIN \"fixture\" \"private\"\r\n");
            stream
                .get_mut()
                .write_all(format!("{tag} OK authenticated\r\n").as_bytes())
                .await
                .unwrap();
            line.clear();
            stream.read_line(&mut line).await.unwrap();
            let (tag, command) = line.split_once(' ').unwrap();
            assert_eq!(command, "NOOP\r\n");
            stream
                .get_mut()
                .write_all(format!("{tag} OK completed\r\n").as_bytes())
                .await
                .unwrap();
            let mut byte = [0];
            assert_eq!(stream.read(&mut byte).await.unwrap(), 0);
        });
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut client = connectImapTls(
                address,
                "localhost",
                Arc::new(clientConfig()),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
            assert!(client.read_response().await.unwrap().is_some());
            let mut session = match client.login("fixture", "private").await {
                Ok(session) => session,
                Err(_) => panic!("Fixture login failed"),
            };
            session.noop().await.unwrap();
            session.get_mut().shutdown().await.unwrap();
            drop(session);
            peer.await.unwrap();
        })
        .await
        .unwrap();
    });
}
#[test]
fn rejectsUntrustedOrWrongNameBeforeImapCommands() {
    runtime().block_on(async {
        for trusted in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let peer = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                assert!(
                    tls::acceptTls(socket, Arc::new(serverConfig()), Duration::from_secs(2))
                        .await
                        .is_err()
                );
            });
            let config = if trusted {
                clientConfig()
            } else {
                tls::createTlsConfig().unwrap()
            };
            let name = if trusted {
                "wrong.example"
            } else {
                "localhost"
            };
            assert!(
                connectImapTls(address, name, Arc::new(config), Duration::from_secs(2))
                    .await
                    .is_err()
            );
            peer.await.unwrap();
        }
        let address = "127.0.0.1:1".parse().unwrap();
        assert_eq!(
            connectImapTls(
                address,
                "localhost",
                Arc::new(clientConfig()),
                Duration::ZERO
            )
            .await
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidInput
        );
    });
}

#[test]
fn callerDeadlineAndDropCloseIdleGreeting() {
    runtime().block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut stream =
                tls::acceptTls(socket, Arc::new(serverConfig()), Duration::from_secs(2))
                    .await
                    .unwrap();
            let mut byte = [0];
            let result = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut byte))
                .await
                .unwrap();
            assert!(
                matches!(result, Ok(0))
                    || result.is_err_and(|error| error.kind() == io::ErrorKind::UnexpectedEof)
            );
        });
        let mut client = connectImapTls(
            address,
            "localhost",
            Arc::new(clientConfig()),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(30), client.read_response())
                .await
                .is_err()
        );
        drop(client);
        peer.await.unwrap();
    });
}

#[test]
fn credentialLineInjectionNeverReachesWire() {
    runtime().block_on(async {
        for (user, password) in [
            ("fixture\r\nNOOP", "private"),
            ("fixture", "private\nLOGOUT"),
        ] {
            tokio::time::timeout(Duration::from_secs(3), async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap();
                let peer = tokio::spawn(async move {
                    let (socket, _) = listener.accept().await.unwrap();
                    let mut stream =
                        tls::acceptTls(socket, Arc::new(serverConfig()), Duration::from_secs(2))
                            .await
                            .unwrap();
                    stream.write_all(b"* OK fixture ready\r\n").await.unwrap();
                    let mut byte = [0];
                    assert_eq!(stream.read(&mut byte).await.unwrap(), 0);
                });
                let mut client = connectImapTls(
                    address,
                    "localhost",
                    Arc::new(clientConfig()),
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
                assert!(client.read_response().await.unwrap().is_some());
                let mut client = match client.login(user, password).await {
                    Err((_, client)) => client,
                    Ok(_) => panic!("Injected credentials were accepted"),
                };
                client.get_mut().shutdown().await.unwrap();
                drop(client);
                peer.await.unwrap();
            })
            .await
            .unwrap();
        }
    });
}
