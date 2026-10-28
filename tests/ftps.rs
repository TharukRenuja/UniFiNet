#![cfg(feature = "ftps")]
#![allow(non_snake_case)]
use std::{io, sync::Arc, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use unifinet::protocols::{
    ftp::{connectFtps, connectImplicitFtps},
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
    roots
        .add(CertificateDer::from_pem_slice(include_bytes!("fixtures/other-ca.pem")).unwrap())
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
fn otherServerConfig() -> ServerConfig {
    ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(include_bytes!("fixtures/other.pem")).unwrap()],
            PrivateKeyDer::from_pem_slice(include_bytes!("fixtures/other-key.pem")).unwrap(),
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
                        ("USER fixture\r\n", "331 Password required\r\n"),
                        ("USER fixture\r\n", "331 Password required\r\n"),
                        ("USER fixture\r\n", "331 Password required\r\n"),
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
                    for injected in [
                        "fixture\r\nDELE victim",
                        "fixture\nDELE victim",
                        "fixture\rDELE victim",
                    ] {
                        assert!(client.login(injected, "disposable").await.is_err());
                        assert!(client.cwd(injected).await.is_err());
                    }
                    for injected in [
                        "disposable\r\nDELE victim",
                        "disposable\nDELE victim",
                        "disposable\rDELE victim",
                    ] {
                        assert!(client.login("fixture", injected).await.is_err());
                    }
                    // Only USER exchanges then NOOP may arrive; no injected PASS/path command.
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

#[test]
fn privateBinaryTransfersUseControlPeerAndConsumeFinalReplies() {
    runtime().block_on(async {
        for implicit in [false, true] {
            tokio::time::timeout(Duration::from_secs(6), async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap();
                let payload: Vec<u8> = (0..1024).map(|value| (value % 256) as u8).collect();
                let expected = payload.clone();
                let peer = tokio::spawn(async move {
                    let (socket, _) = listener.accept().await.unwrap();
                    let mut plain = BufReader::new(socket);
                    let mut command = String::new();
                    if !implicit {
                        plain
                            .get_mut()
                            .write_all(b"220 Fixture ready\r\n")
                            .await
                            .unwrap();
                        plain.read_line(&mut command).await.unwrap();
                        assert_eq!(command, "AUTH TLS\r\n");
                        plain
                            .get_mut()
                            .write_all(b"234 Begin TLS\r\n")
                            .await
                            .unwrap();
                    }
                    let mut control = BufReader::new(
                        tls::acceptTls(
                            plain.into_inner(),
                            Arc::new(serverConfig()),
                            Duration::from_secs(2),
                        )
                        .await
                        .unwrap(),
                    );
                    if implicit {
                        control
                            .get_mut()
                            .write_all(b"220 Encrypted greeting\r\n")
                            .await
                            .unwrap();
                    }
                    for (expected, reply) in [
                        ("PBSZ 0\r\n", "200 PBSZ accepted\r\n"),
                        ("PROT P\r\n", "200 Private data accepted\r\n"),
                        ("USER fixture\r\n", "331 Password required\r\n"),
                        ("PASS disposable\r\n", "230 Authenticated\r\n"),
                        ("TYPE I\r\n", "200 Binary\r\n"),
                    ] {
                        command.clear();
                        control.read_line(&mut command).await.unwrap();
                        assert_eq!(command, expected);
                        control.get_mut().write_all(reply.as_bytes()).await.unwrap();
                    }
                    let dataListener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let port = dataListener.local_addr().unwrap().port();
                    for (upload, offset) in [(false, 0), (false, 513), (true, 0)] {
                        command.clear();
                        control.read_line(&mut command).await.unwrap();
                        assert_eq!(command, "PASV\r\n");
                        // This different loopback IP has no listener; only control-peer remapping succeeds.
                        control
                            .get_mut()
                            .write_all(
                                format!(
                                    "227 Passive (127,0,0,2,{},{})\r\n",
                                    port / 256,
                                    port % 256
                                )
                                .as_bytes(),
                            )
                            .await
                            .unwrap();
                        if offset > 0 {
                            command.clear();
                            control.read_line(&mut command).await.unwrap();
                            assert_eq!(command, format!("REST {offset}\r\n"));
                            control
                                .get_mut()
                                .write_all(b"350 Restart accepted\r\n")
                                .await
                                .unwrap();
                        }
                        command.clear();
                        control.read_line(&mut command).await.unwrap();
                        assert_eq!(
                            command,
                            if upload {
                                "STOR fixture-upload\r\n"
                            } else {
                                "RETR fixture-download\r\n"
                            }
                        );
                        control
                            .get_mut()
                            .write_all(b"150 Opening protected transfer\r\n")
                            .await
                            .unwrap();
                        let (socket, source) = dataListener.accept().await.unwrap();
                        assert!(source.ip().is_loopback());
                        let mut data = tls::acceptTls(
                            socket,
                            Arc::new(serverConfig()),
                            Duration::from_secs(2),
                        )
                        .await
                        .unwrap();
                        if upload {
                            let mut received = Vec::new();
                            (&mut data)
                                .take(1025)
                                .read_to_end(&mut received)
                                .await
                                .unwrap();
                            assert_eq!(received, expected);
                            data.shutdown().await.unwrap();
                        } else {
                            data.write_all(&expected[offset..]).await.unwrap();
                            data.shutdown().await.unwrap();
                            assert_eq!(data.read(&mut [0]).await.unwrap(), 0);
                        }
                        drop(data);
                        control
                            .get_mut()
                            .write_all(b"226 Transfer complete\r\n")
                            .await
                            .unwrap();
                    }
                    for (expected, reply) in [
                        ("NOOP\r\n", "200 Synchronized\r\n"),
                        ("QUIT\r\n", "221 Goodbye\r\n"),
                    ] {
                        command.clear();
                        control.read_line(&mut command).await.unwrap();
                        assert_eq!(command, expected);
                        control.get_mut().write_all(reply.as_bytes()).await.unwrap();
                    }
                });
                let mut client = connectForMode(
                    implicit,
                    address,
                    "localhost",
                    Arc::new(clientConfig()),
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
                client.login("fixture", "disposable").await.unwrap();
                client
                    .transfer_type(unifinet::protocols::ftp::suppaftp::types::FileType::Binary)
                    .await
                    .unwrap();
                let transfer = client.retr_as_stream("fixture-download").await.unwrap();
                let mut bounded = transfer.take(1025);
                let mut received = Vec::new();
                bounded.read_to_end(&mut received).await.unwrap();
                assert_eq!(received, payload);
                bounded.into_inner().finish().await.unwrap();
                client.resume_transfer(513).await.unwrap();
                let transfer = client.retr_as_stream("fixture-download").await.unwrap();
                let mut bounded = transfer.take(1025);
                let mut suffix = Vec::new();
                bounded.read_to_end(&mut suffix).await.unwrap();
                assert_eq!(suffix, payload[513..]);
                bounded.into_inner().finish().await.unwrap();
                let mut transfer = client.put_with_stream("fixture-upload").await.unwrap();
                transfer.write_all(&payload).await.unwrap();
                transfer.finish().await.unwrap();
                client.noop().await.unwrap();
                client.quit().await.unwrap();
                peer.await.unwrap();
            })
            .await
            .unwrap();
        }
    });
}

#[test]
fn dataChannelRejectsTrustedCertificateForAnotherName() {
    runtime().block_on(async {
        tokio::time::timeout(Duration::from_secs(5), async {
            // Establish that this CA/key is trusted; only its hostname differs from localhost.
            let (client, server) = tokio::io::duplex(8192);
            let accepted = tokio::spawn(tls::acceptTls(
                server,
                Arc::new(otherServerConfig()),
                Duration::from_secs(2),
            ));
            let mut client = tls::upgradeTls(
                client,
                "other.fixture",
                Arc::new(clientConfig()),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
            client.shutdown().await.unwrap();
            let mut server = accepted.await.unwrap().unwrap();
            assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let peer = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let mut plain = BufReader::new(socket);
                plain.get_mut().write_all(b"220 Fixture\r\n").await.unwrap();
                let mut command = String::new();
                plain.read_line(&mut command).await.unwrap();
                assert_eq!(command, "AUTH TLS\r\n");
                plain
                    .get_mut()
                    .write_all(b"234 Begin TLS\r\n")
                    .await
                    .unwrap();
                let mut control = BufReader::new(
                    tls::acceptTls(
                        plain.into_inner(),
                        Arc::new(serverConfig()),
                        Duration::from_secs(2),
                    )
                    .await
                    .unwrap(),
                );
                for (expected, reply) in [
                    ("PBSZ 0\r\n", "200 PBSZ\r\n"),
                    ("PROT P\r\n", "200 Private\r\n"),
                ] {
                    command.clear();
                    control.read_line(&mut command).await.unwrap();
                    assert_eq!(command, expected);
                    control.get_mut().write_all(reply.as_bytes()).await.unwrap();
                }
                let data = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = data.local_addr().unwrap().port();
                command.clear();
                control.read_line(&mut command).await.unwrap();
                assert_eq!(command, "PASV\r\n");
                control
                    .get_mut()
                    .write_all(
                        format!("227 Passive (127,0,0,1,{},{})\r\n", port / 256, port % 256)
                            .as_bytes(),
                    )
                    .await
                    .unwrap();
                command.clear();
                control.read_line(&mut command).await.unwrap();
                assert_eq!(command, "STOR fixture\r\n");
                control
                    .get_mut()
                    .write_all(b"150 Protected upload\r\n")
                    .await
                    .unwrap();
                let (socket, _) = data.accept().await.unwrap();
                assert!(
                    tls::acceptTls(
                        socket,
                        Arc::new(otherServerConfig()),
                        Duration::from_secs(2)
                    )
                    .await
                    .is_err()
                );
                let read = control.read(&mut [0]).await;
                assert!(
                    matches!(read, Ok(0))
                        || read.is_err_and(|error| error.kind() == io::ErrorKind::UnexpectedEof)
                );
            });
            let mut ftp = connectFtps(
                address,
                "localhost",
                Arc::new(clientConfig()),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
            let error = ftp
                .put_with_stream("fixture")
                .await
                .err()
                .expect("Wrong-name data certificate accepted");
            assert!(matches!(
                error,
                unifinet::protocols::ftp::suppaftp::FtpError::SecureError(_)
            ));
            drop(ftp);
            peer.await.unwrap();
        })
        .await
        .unwrap();
    });
}

#[test]
fn implicitTlsPrecedesGreetingAndRequiresPrivateProtection() {
    runtime().block_on(async {
        for refused in [None, Some("PBSZ 0\r\n"), Some("PROT P\r\n")] {
            tokio::time::timeout(Duration::from_secs(4), async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap();
                let peer = tokio::spawn(async move {
                    let (socket, _) = listener.accept().await.unwrap();
                    let stream =
                        tls::acceptTls(socket, Arc::new(serverConfig()), Duration::from_secs(2))
                            .await
                            .unwrap();
                    let mut stream = BufReader::new(stream);
                    stream
                        .get_mut()
                        .write_all(b"220 Encrypted greeting\r\n")
                        .await
                        .unwrap();
                    for expected in ["PBSZ 0\r\n", "PROT P\r\n", "NOOP\r\n", "QUIT\r\n"] {
                        let mut command = String::new();
                        stream.read_line(&mut command).await.unwrap();
                        assert_eq!(command, expected);
                        if refused == Some(expected) {
                            stream
                                .get_mut()
                                .write_all(b"534 Protection refused\r\n")
                                .await
                                .unwrap();
                            let result = stream.read(&mut [0]).await;
                            assert!(
                                matches!(result, Ok(0))
                                    || result.is_err_and(
                                        |error| error.kind() == io::ErrorKind::UnexpectedEof
                                    )
                            );
                            return;
                        }
                        stream
                            .get_mut()
                            .write_all(if expected == "QUIT\r\n" {
                                b"221 Goodbye\r\n"
                            } else {
                                b"200 OK\r\n"
                            })
                            .await
                            .unwrap();
                    }
                });
                let result = connectImplicitFtps(
                    address,
                    "localhost",
                    Arc::new(clientConfig()),
                    Duration::from_secs(2),
                )
                .await;
                if refused.is_none() {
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

async fn connectForMode(
    implicit: bool,
    address: std::net::SocketAddr,
    name: &str,
    config: Arc<ClientConfig>,
    timeout: Duration,
) -> io::Result<unifinet::protocols::ftp::suppaftp::tokio::AsyncRustlsFtpStream> {
    if implicit {
        connectImplicitFtps(address, name, config, timeout).await
    } else {
        connectFtps(address, name, config, timeout).await
    }
}

#[test]
fn implicitRejectsWrongIdentityAndInvalidInputBeforeCredentials() {
    runtime().block_on(async {
        tokio::time::timeout(Duration::from_secs(4), async {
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
                assert!(
                    connectImplicitFtps(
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
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            for (name, timeout) in [
                ("", Duration::from_secs(1)),
                ("bad/name", Duration::from_secs(1)),
                ("localhost", Duration::ZERO),
                ("localhost", Duration::MAX),
            ] {
                assert_eq!(
                    connectImplicitFtps(address, name, Arc::new(clientConfig()), timeout)
                        .await
                        .err()
                        .unwrap()
                        .kind(),
                    io::ErrorKind::InvalidInput
                );
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(50), listener.accept())
                    .await
                    .is_err()
            );
        })
        .await
        .unwrap();
    });
}

#[test]
fn implicitSetupDeadlineAndCancellationCloseOwnedConnection() {
    runtime().block_on(async {
        for greeting in [false, true] {
            for cancel in [false, true] {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap();
                let peer = tokio::spawn(async move {
                    let (socket, _) = listener.accept().await.unwrap();
                    if greeting {
                        let mut stream = tls::acceptTls(
                            socket,
                            Arc::new(serverConfig()),
                            Duration::from_secs(2),
                        )
                        .await
                        .unwrap();
                        let result = stream.read(&mut [0]).await;
                        assert!(
                            matches!(result, Ok(0))
                                || result.is_err_and(
                                    |error| error.kind() == io::ErrorKind::UnexpectedEof
                                )
                        );
                    } else {
                        let mut socket = socket;
                        let mut hello = Vec::new();
                        socket.read_to_end(&mut hello).await.unwrap();
                        assert!(!hello.is_empty());
                    }
                });
                let operation = connectImplicitFtps(
                    address,
                    "localhost",
                    Arc::new(clientConfig()),
                    if cancel {
                        Duration::from_secs(2)
                    } else {
                        Duration::from_millis(150)
                    },
                );
                if cancel {
                    assert!(
                        tokio::time::timeout(Duration::from_millis(150), operation)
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

#[test]
fn implicitRejectsPlaintextGreetingWithoutDowngrade() {
    runtime().block_on(async {
        tokio::time::timeout(Duration::from_secs(3), async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let peer = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                socket.write_all(b"220 Plaintext only\r\n").await.unwrap();
                let mut received = Vec::new();
                // TLS rejection can close with FIN or reset after unread plaintext.
                match socket.read_to_end(&mut received).await {
                    Ok(_) => (),
                    Err(error) => assert_eq!(error.kind(), io::ErrorKind::ConnectionReset),
                }
                assert!(!received.is_empty());
                assert_eq!(
                    received[0], 22,
                    "Only a TLS handshake may precede rejection"
                );
            });
            assert!(
                connectImplicitFtps(
                    address,
                    "localhost",
                    Arc::new(clientConfig()),
                    Duration::from_secs(2)
                )
                .await
                .is_err()
            );
            peer.await.unwrap();
        })
        .await
        .unwrap();
    });
}
