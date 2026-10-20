#![cfg(feature = "quic")]
#![allow(non_snake_case)]
use quinn::rustls::{
    self,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use std::{io, sync::Arc, time::Duration};
use unifinet::protocols::quic::{self, quinn};
fn clientConfig(trusted: bool) -> quinn::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    if trusted {
        roots
            .add(CertificateDer::from_pem_slice(include_bytes!("fixtures/ca.pem")).unwrap())
            .unwrap();
    }
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![b"unifinet-test".to_vec()];
    let mut config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
    ));
    let mut transport = quinn::TransportConfig::default();
    transport.initial_rtt(Duration::from_millis(20));
    transport.max_idle_timeout(Some(Duration::from_millis(500).try_into().unwrap()));
    config.transport_config(Arc::new(transport));
    config
}
fn serverConfig() -> quinn::ServerConfig {
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from_pem_slice(include_bytes!("fixtures/localhost.pem")).unwrap()],
        PrivateKeyDer::from_pem_slice(include_bytes!("fixtures/localhost-key.pem")).unwrap(),
    )
    .unwrap();
    tls.alpn_protocols = vec![b"unifinet-test".to_vec()];
    quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
    ))
}
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}
#[test]
fn verifiedIdentityAndEncryptedBidirectionalStream() {
    runtime().block_on(async {
        for (trusted, name) in [
            (false, "localhost"),
            (true, "wrong.example"),
            (true, "localhost"),
        ] {
            let server =
                quinn::Endpoint::server(serverConfig(), "127.0.0.1:0".parse().unwrap()).unwrap();
            let client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            let target = server.local_addr().unwrap();
            let accepted = trusted && name == "localhost";
            let listener = server.clone();
            let peer = tokio::spawn(async move {
                let incoming = tokio::time::timeout(Duration::from_secs(3), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
                let result = quic::acceptQuic(incoming, Duration::from_secs(3)).await;
                if !accepted {
                    assert!(result.is_err());
                    return;
                }
                let connection = result.unwrap();
                let (mut send, mut receive) = connection.accept_bi().await.unwrap();
                assert_eq!(receive.read_to_end(64).await.unwrap(), b"ping");
                send.write_all(b"pong").await.unwrap();
                send.finish().unwrap();
                connection.closed().await;
            });
            let result = quic::connectQuic(
                &client,
                target,
                name,
                clientConfig(trusted),
                Duration::from_secs(3),
            )
            .await;
            if accepted {
                let connection = result.unwrap();
                let (mut send, mut receive) = connection.open_bi().await.unwrap();
                send.write_all(b"ping").await.unwrap();
                send.finish().unwrap();
                assert_eq!(receive.read_to_end(64).await.unwrap(), b"pong");
                connection.close(0u32.into(), b"done");
            } else {
                assert!(
                    result
                        .unwrap_err()
                        .get_ref()
                        .unwrap()
                        .is::<quinn::ConnectionError>()
                );
            }
            tokio::time::timeout(Duration::from_secs(3), peer)
                .await
                .unwrap()
                .unwrap();
            client.close(0u32.into(), b"done");
            server.close(0u32.into(), b"done");
        }
    });
}
#[test]
fn invalidInputTimeoutAndCancellationLeaveEndpointUsable() {
    let _ = quic::createQuicConfig().unwrap();
    runtime().block_on(async {
        let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let target = silent.local_addr().unwrap();
        for (name, timeout) in [
            ("localhost", Duration::ZERO),
            ("", Duration::from_secs(1)),
            ("localhost", Duration::MAX),
        ] {
            assert_eq!(
                quic::connectQuic(&endpoint, target, name, clientConfig(true), timeout)
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        assert_eq!(endpoint.open_connections(), 0);
        let nativeTimeout = quic::connectQuic(
            &endpoint,
            target,
            "localhost",
            clientConfig(true),
            Duration::from_secs(3),
        )
        .await
        .unwrap_err();
        assert_eq!(nativeTimeout.kind(), io::ErrorKind::TimedOut);
        assert!(
            nativeTimeout
                .get_ref()
                .unwrap()
                .is::<quinn::ConnectionError>()
        );

        assert_eq!(
            quic::connectQuic(
                &endpoint,
                target,
                "localhost",
                clientConfig(true),
                Duration::from_millis(20)
            )
            .await
            .unwrap_err()
            .kind(),
            io::ErrorKind::TimedOut
        );
        let cancelled = tokio::time::timeout(
            Duration::from_millis(20),
            quic::connectQuic(
                &endpoint,
                target,
                "localhost",
                clientConfig(true),
                Duration::from_secs(3),
            ),
        )
        .await;
        assert!(cancelled.is_err());
        tokio::time::timeout(Duration::from_secs(3), endpoint.wait_idle())
            .await
            .unwrap();
        let server =
            quinn::Endpoint::server(serverConfig(), "127.0.0.1:0".parse().unwrap()).unwrap();
        let target = server.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let incoming = server.accept().await.unwrap();
            let connection = quic::acceptQuic(incoming, Duration::from_secs(3))
                .await
                .unwrap();
            connection.closed().await;
        });
        let connection = quic::connectQuic(
            &endpoint,
            target,
            "localhost",
            clientConfig(true),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        connection.close(0u32.into(), b"done");
        tokio::time::timeout(Duration::from_secs(3), peer)
            .await
            .unwrap()
            .unwrap();
    });
}
#[test]
fn invalidServerDeadlineRefusesOnlyIncomingAttempt() {
    runtime().block_on(async {
        let server =
            quinn::Endpoint::server(serverConfig(), "127.0.0.1:0".parse().unwrap()).unwrap();
        let target = server.local_addr().unwrap();
        let client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let peer = tokio::spawn(async move {
            let incoming = server.accept().await.unwrap();
            assert_eq!(
                quic::acceptQuic(incoming, Duration::ZERO)
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
            assert!(server.local_addr().is_ok());
        });
        assert!(
            quic::connectQuic(
                &client,
                target,
                "localhost",
                clientConfig(true),
                Duration::from_secs(3)
            )
            .await
            .is_err()
        );
        tokio::time::timeout(Duration::from_secs(3), peer)
            .await
            .unwrap()
            .unwrap();
        assert!(client.local_addr().is_ok());
    });
}
