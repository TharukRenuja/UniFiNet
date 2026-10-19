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
                let result = tokio_rustls::TlsAcceptor::from(Arc::new(serverConfig()))
                    .accept(socket)
                    .await;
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
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        assert!(error.raw_os_error().is_some());
    });
}
