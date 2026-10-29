#![cfg(feature = "tls")]
#![allow(non_snake_case)]
use std::{io, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use unifinet::protocols::tls::{
    self,
    rustls::{
        ClientConfig, RootCertStore, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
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
fn trustNameAndEncryptedExchange() {
    runtime().block_on(async {
        for (trusted, name) in [
            (false, "localhost"),
            (true, "wrong.example"),
            (true, "localhost"),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let accepted = trusted && name == "localhost";
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let result =
                    tls::acceptTls(socket, Arc::new(serverConfig()), Duration::from_secs(3)).await;
                if !accepted {
                    assert!(result.is_err());
                    return;
                }
                let mut stream = result.unwrap();
                let mut bytes = [0; 4];
                stream.read_exact(&mut bytes).await.unwrap();
                assert_eq!(&bytes, b"ping");
                stream.write_all(b"pong").await.unwrap();
                stream.shutdown().await.unwrap();
            });
            let config = if trusted {
                clientConfig()
            } else {
                tls::createTlsConfig().unwrap()
            };
            let result =
                tls::connectTls(address, name, Arc::new(config), Duration::from_secs(3)).await;
            if accepted {
                let mut stream = result.unwrap();
                stream.write_all(b"ping").await.unwrap();
                let mut bytes = [0; 4];
                stream.read_exact(&mut bytes).await.unwrap();
                assert_eq!(&bytes, b"pong");
            } else {
                assert_eq!(result.err().unwrap().kind(), io::ErrorKind::InvalidData);
            }
            tokio::time::timeout(Duration::from_secs(3), server)
                .await
                .unwrap()
                .unwrap();
        }
    });
}
#[test]
fn stalledHandshakeExpiresAndClosesConnection() {
    runtime().block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut bytes))
                .await
                .unwrap()
                .unwrap();
            assert!(!bytes.is_empty());
        });
        let started = std::time::Instant::now();
        let result = tls::connectTls(
            address,
            "localhost",
            Arc::new(clientConfig()),
            Duration::from_millis(50),
        )
        .await;
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(2));
        peer.await.unwrap();
    });
}
#[test]
fn invalidInputsNeverConnect() {
    runtime().block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let config = Arc::new(clientConfig());
        for (name, timeout) in [
            ("localhost", Duration::ZERO),
            ("localhost", Duration::MAX),
            ("", Duration::from_secs(1)),
            ("not a name", Duration::from_secs(1)),
        ] {
            assert_eq!(
                tls::connectTls(address, name, config.clone(), timeout)
                    .await
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        let name = "x".repeat(256);
        assert_eq!(
            tls::connectTls(address, &name, config, Duration::from_secs(1))
                .await
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err()
        );
    });
}

#[test]
fn nativeTcpFailureKeepsItsError() {
    runtime().block_on(async {
        let started = std::time::Instant::now();
        let reserved = tokio::net::TcpSocket::new_v4().unwrap();
        reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let result = tls::connectTls(
            reserved.local_addr().unwrap(),
            "localhost",
            Arc::new(clientConfig()),
            Duration::from_secs(1),
        )
        .await;
        let error = result.err().unwrap();
        match error.kind() {
            io::ErrorKind::ConnectionRefused => assert!(error.raw_os_error().is_some()),
            io::ErrorKind::TimedOut => assert!(
                error.raw_os_error().is_some() || started.elapsed() >= Duration::from_secs(1)
            ),
            _ => panic!("Unexpected native TCP outcome: {error}"),
        }
    });
}

#[test]
fn serverTimeoutAndInvalidInputCloseWithoutPlaintext() {
    runtime().block_on(async {
        for (timeout, expected) in [
            (Duration::ZERO, io::ErrorKind::InvalidInput),
            (Duration::MAX, io::ErrorKind::InvalidInput),
            (Duration::from_millis(50), io::ErrorKind::TimedOut),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut peer = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (socket, _) = listener.accept().await.unwrap();
            let result = tls::acceptTls(socket, Arc::new(serverConfig()), timeout).await;
            assert_eq!(result.err().unwrap().kind(), expected);
            let mut bytes = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), peer.read_to_end(&mut bytes))
                .await
                .unwrap()
                .unwrap();
            assert!(bytes.is_empty());
        }
    });
}
#[test]
fn serverRejectsPlaintextAndCancellationClosesSocket() {
    runtime().block_on(async {
        for cancel in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut peer = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (socket, _) = listener.accept().await.unwrap();
            let server = tokio::spawn(tls::acceptTls(
                socket,
                Arc::new(serverConfig()),
                Duration::from_secs(3),
            ));
            if cancel {
                tokio::task::yield_now().await;
                server.abort();
                assert!(server.await.unwrap_err().is_cancelled());
            } else {
                peer.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
                let result = tokio::time::timeout(Duration::from_secs(2), server)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(result.err().unwrap().kind(), io::ErrorKind::InvalidData);
            }
            let mut bytes = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), peer.read_to_end(&mut bytes))
                .await
                .unwrap()
                .unwrap();
            assert!(!bytes.starts_with(b"HTTP/"));
        }
    });
}

#[test]
fn serverRetainsRequiredClientCertificatePolicy() {
    runtime().block_on(async {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(include_bytes!("fixtures/ca.pem")).unwrap())
            .unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            provider.clone(),
        )
        .build()
        .unwrap();
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![
                    CertificateDer::from_pem_slice(include_bytes!("fixtures/localhost.pem"))
                        .unwrap(),
                ],
                PrivateKeyDer::from_pem_slice(include_bytes!("fixtures/localhost-key.pem"))
                    .unwrap(),
            )
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            tls::acceptTls(socket, Arc::new(config), Duration::from_secs(2)).await
        });
        let result = tls::connectTls(
            address,
            "localhost",
            Arc::new(clientConfig()),
            Duration::from_secs(2),
        )
        .await;
        if let Ok(mut stream) = result {
            let mut byte = [0];
            let read = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut byte))
                .await
                .unwrap();
            assert!(read.is_err() || read.unwrap() == 0);
        }
        let error = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap()
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    });
}

#[test]
fn callerStreamUpgradeAuthenticatesNameAndOwnsFailure() {
    runtime().block_on(async {
        for name in ["localhost", "wrong.example"] {
            let (client, server) = tokio::io::duplex(8192);
            let accepted = name == "localhost";
            let peer = tokio::spawn(async move {
                let result =
                    tls::acceptTls(server, Arc::new(serverConfig()), Duration::from_secs(2)).await;
                if !accepted {
                    assert!(result.is_err());
                    return;
                }
                let mut stream = result.unwrap();
                stream.write_all(b"ready").await.unwrap();
                let mut byte = [0];
                assert_eq!(stream.read(&mut byte).await.unwrap(), 0);
            });
            tokio::time::timeout(Duration::from_secs(3), async {
                let result = tls::upgradeTls(
                    client,
                    name,
                    Arc::new(clientConfig()),
                    Duration::from_secs(2),
                )
                .await;
                if accepted {
                    let mut stream = result.unwrap();
                    let mut bytes = [0; 5];
                    stream.read_exact(&mut bytes).await.unwrap();
                    assert_eq!(&bytes, b"ready");
                    stream.shutdown().await.unwrap();
                } else {
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
                }
                peer.await.unwrap();
            })
            .await
            .unwrap();
        }
        let (client, mut peer) = tokio::io::duplex(8);
        assert_eq!(
            tls::upgradeTls(
                client,
                "localhost",
                Arc::new(clientConfig()),
                Duration::ZERO
            )
            .await
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    });
}

#[test]
fn upgradeRetainsUnreadBufferedBytes() {
    runtime().block_on(async {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let (client, mut peer) = tokio::io::duplex(8192);
        let invalidTls = b"unexpected plaintext before TLS";
        peer.write_all(invalidTls).await.unwrap();
        let mut client = BufReader::new(client);
        assert_eq!(client.fill_buf().await.unwrap(), invalidTls);
        let result = tls::upgradeTls(
            client,
            "localhost",
            Arc::new(clientConfig()),
            Duration::from_secs(1),
        )
        .await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        let mut observed = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), peer.read_to_end(&mut observed))
            .await
            .unwrap()
            .unwrap();
    });
}

#[test]
fn genericServerDeadlineAndCancellationReleaseOwnedStream() {
    runtime().block_on(async {
        for cancel in [false, true] {
            let (server, mut peer) = tokio::io::duplex(64);
            let operation = tls::acceptTls(
                server,
                Arc::new(serverConfig()),
                if cancel {
                    Duration::from_secs(1)
                } else {
                    Duration::from_millis(10)
                },
            );
            if cancel {
                assert!(
                    tokio::time::timeout(Duration::from_millis(10), operation)
                        .await
                        .is_err()
                );
            } else {
                assert_eq!(operation.await.unwrap_err().kind(), io::ErrorKind::TimedOut);
            }
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), peer.read(&mut [0]))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
        }
    });
}
