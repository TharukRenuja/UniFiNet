#![cfg(feature = "ftps")]
#![allow(non_snake_case)]
use std::{io, sync::Arc, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use unifinet::protocols::{
    ftp::connectFtps,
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
fn mandatoryTlsPrivateProtectionAndNoAutomaticLogin() {
    runtime().block_on(async {
        for mode in [0, 1, 2] {
            tokio::time::timeout(Duration::from_secs(4), async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap();
                let peer = tokio::spawn(async move {
                    let (socket, _) = listener.accept().await.unwrap();
                    let mut plain = BufReader::new(socket);
                    plain
                        .get_mut()
                        .write_all(b"220 Fixture ready\r\n")
                        .await
                        .unwrap();
                    let mut command = String::new();
                    plain.read_line(&mut command).await.unwrap();
                    assert_eq!(command, "AUTH TLS\r\n");
                    if mode == 1 {
                        plain
                            .get_mut()
                            .write_all(b"500 TLS unavailable\r\n")
                            .await
                            .unwrap();
                        assert_eq!(plain.read(&mut [0]).await.unwrap(), 0);
                        return;
                    }
                    plain
                        .get_mut()
                        .write_all(b"234 Begin TLS\r\n")
                        .await
                        .unwrap();
                    let stream = tls::acceptTls(
                        plain.into_inner(),
                        Arc::new(serverConfig()),
                        Duration::from_secs(2),
                    )
                    .await
                    .unwrap();
                    let mut secured = BufReader::new(stream);
                    for (expected, reply) in [
                        ("PBSZ 0\r\n", "200 PBSZ accepted\r\n"),
                        (
                            "PROT P\r\n",
                            if mode == 2 {
                                "534 Private data denied\r\n"
                            } else {
                                "200 Private data accepted\r\n"
                            },
                        ),
                        ("NOOP\r\n", "200 OK\r\n"),
                        ("QUIT\r\n", "221 Goodbye\r\n"),
                    ] {
                        command.clear();
                        secured.read_line(&mut command).await.unwrap();
                        assert_eq!(command, expected);
                        secured.get_mut().write_all(reply.as_bytes()).await.unwrap();
                        if mode == 2 && expected.starts_with("PROT") {
                            let read = secured.read(&mut [0]).await;
                            assert!(
                                matches!(read, Ok(0))
                                    || read.is_err_and(
                                        |error| error.kind() == io::ErrorKind::UnexpectedEof
                                    )
                            );
                            return;
                        }
                    }
                });
                let result = connectFtps(
                    address,
                    "localhost",
                    Arc::new(clientConfig()),
                    Duration::from_secs(2),
                )
                .await;
                if mode == 0 {
                    let mut client = result.unwrap();
                    client.noop().await.unwrap();
                    client.quit().await.unwrap();
                } else {
                    assert!(result.is_err());
                }
                peer.await.unwrap();
            })
            .await
            .unwrap();
        }
    });
}
#[test]
fn rejectsCertificateAndIdentityBeforeCredentials() {
    runtime().block_on(async {
        for trusted in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let peer = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(socket);
                stream
                    .get_mut()
                    .write_all(b"220 Fixture\r\n")
                    .await
                    .unwrap();
                let mut command = String::new();
                stream.read_line(&mut command).await.unwrap();
                assert_eq!(command, "AUTH TLS\r\n");
                stream
                    .get_mut()
                    .write_all(b"234 Begin TLS\r\n")
                    .await
                    .unwrap();
                assert!(
                    tls::acceptTls(
                        stream.into_inner(),
                        Arc::new(serverConfig()),
                        Duration::from_secs(2)
                    )
                    .await
                    .is_err()
                );
            });
            let config = if trusted {
                clientConfig()
            } else {
                tls::createTlsConfig().unwrap()
            };
            assert!(
                connectFtps(
                    address,
                    if trusted {
                        "wrong.example"
                    } else {
                        "localhost"
                    },
                    Arc::new(config),
                    Duration::from_secs(2)
                )
                .await
                .is_err()
            );
            peer.await.unwrap();
        }
        assert_eq!(
            connectFtps(
                "127.0.0.1:1".parse().unwrap(),
                "localhost",
                Arc::new(clientConfig()),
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

#[test]
fn stalledGreetingAndTlsHandshakeCloseOnTimeoutOrCancellation() {
    runtime().block_on(async {
        for handshake in [false, true] {
            for cancel in [false, true] {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap();
                let peer = tokio::spawn(async move {
                    let (socket, _) = listener.accept().await.unwrap();
                    let mut stream = BufReader::new(socket);
                    if handshake {
                        stream
                            .get_mut()
                            .write_all(b"220 Fixture\r\n")
                            .await
                            .unwrap();
                        let mut command = String::new();
                        stream.read_line(&mut command).await.unwrap();
                        assert_eq!(command, "AUTH TLS\r\n");
                        stream
                            .get_mut()
                            .write_all(b"234 Begin TLS\r\n")
                            .await
                            .unwrap();
                    }
                    let mut bytes = Vec::new();
                    stream.read_to_end(&mut bytes).await.unwrap();
                    assert_eq!(!bytes.is_empty(), handshake);
                });
                let operation = connectFtps(
                    address,
                    "localhost",
                    Arc::new(clientConfig()),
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
        }
    });
}
