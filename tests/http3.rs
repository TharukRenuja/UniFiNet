#![cfg(feature = "http3")]
#![allow(non_snake_case)]
use quinn::rustls::{
    self,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use std::{io, sync::Arc, time::Duration};
use unifinet::protocols::{
    http3::{
        self,
        bytes::{Buf, Bytes},
        http,
    },
    quic::{self, quinn},
};
fn configs(alpn: &[u8]) -> (quinn::ClientConfig, quinn::ServerConfig) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(include_bytes!("fixtures/ca.pem")).unwrap())
        .unwrap();
    let mut client = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![alpn.to_vec()];
    let mut server = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(include_bytes!("fixtures/localhost.pem")).unwrap()],
            PrivateKeyDer::from_pem_slice(include_bytes!("fixtures/localhost-key.pem")).unwrap(),
        )
        .unwrap();
    server.alpn_protocols = vec![alpn.to_vec()];
    (
        quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(client).unwrap(),
        )),
        quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(server).unwrap(),
        )),
    )
}
async fn pair(
    alpn: &[u8],
) -> (
    quinn::Endpoint,
    quinn::Endpoint,
    quinn::Connection,
    quinn::Connection,
) {
    let (clientConfig, serverConfig) = configs(alpn);
    let server = quinn::Endpoint::server(serverConfig, "127.0.0.1:0".parse().unwrap()).unwrap();
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = server.clone();
    let accepted = tokio::spawn(async move {
        quic::acceptQuic(listener.accept().await.unwrap(), Duration::from_secs(3))
            .await
            .unwrap()
    });
    let client = quic::connectQuic(
        &endpoint,
        server.local_addr().unwrap(),
        "localhost",
        clientConfig,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let peer = tokio::time::timeout(Duration::from_secs(3), accepted)
        .await
        .unwrap()
        .unwrap();
    (endpoint, server, client, peer)
}
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}
#[test]
fn http3RequestResponseAndBodiesUseAuthenticatedH3Connection() {
    let _ = http3::createClientConfig().unwrap();
    runtime().block_on(async {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (_endpoint, _server, client, peer) = pair(b"h3").await;
            let native = peer.clone();
            let mut server = http3::openServer(peer, 8192, Duration::from_secs(1))
                .await
                .unwrap();
            let receiver = tokio::spawn(async move {
                let (request, mut stream) = server
                    .accept()
                    .await
                    .unwrap()
                    .unwrap()
                    .resolve_request()
                    .await
                    .unwrap();
                assert_eq!(request.method(), http::Method::POST);
                assert_eq!(request.uri().authority().unwrap().as_str(), "localhost");
                assert_eq!(request.uri().path(), "/test");
                let mut body = Vec::new();
                while let Some(mut data) = stream.recv_data().await.unwrap() {
                    assert!(body.len() + data.remaining() <= 64);
                    let length = data.remaining();
                    body.extend_from_slice(&data.copy_to_bytes(length));
                }
                assert_eq!(&body, b"ping");
                stream
                    .send_response(http::Response::builder().status(201).body(()).unwrap())
                    .await
                    .unwrap();
                stream.send_data(Bytes::from_static(b"pong")).await.unwrap();
                stream.finish().await.unwrap();
                native.closed().await;
            });
            let (mut driver, mut sender) =
                http3::openClient(client.clone(), 8192, Duration::from_secs(1))
                    .await
                    .unwrap();
            let driving = tokio::spawn(async move {
                std::future::poll_fn(|context| driver.poll_close(context)).await
            });
            let mut stream = sender
                .send_request(
                    http::Request::builder()
                        .method("POST")
                        .uri("https://localhost/test")
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            stream.send_data(Bytes::from_static(b"ping")).await.unwrap();
            stream.finish().await.unwrap();
            let response = stream.recv_response().await.unwrap();
            assert_eq!(response.status(), 201);
            assert_eq!(response.version(), http::Version::HTTP_3);
            let mut body = Vec::new();
            while let Some(mut data) = stream.recv_data().await.unwrap() {
                assert!(body.len() + data.remaining() <= 64);
                let length = data.remaining();
                body.extend_from_slice(&data.copy_to_bytes(length));
            }
            assert_eq!(&body, b"pong");
            drop(stream);
            drop(sender);
            client.close(0u32.into(), b"done");
            receiver.await.unwrap();
            driving.await.unwrap();
        })
        .await
        .unwrap();
    });
}
#[test]
fn invalidBudgetsAndWrongAlpnDoNotStartHttp3() {
    runtime().block_on(async { tokio::time::timeout(Duration::from_secs(5),async {
        for alpn in [b"h3".as_slice(),b"different".as_slice()] {
            let (_endpoint,_server,client,peer)=pair(alpn).await;
            if alpn==b"h3" {
                for (limit,timeout) in [(0,Duration::from_secs(1)),(u64::MAX,Duration::from_secs(1)),(8192,Duration::ZERO),(8192,Duration::MAX)] {
                    assert!(matches!(http3::openClient(client.clone(),limit,timeout).await,Err(error) if error.kind()==io::ErrorKind::InvalidInput));
                    assert!(matches!(http3::openServer(peer.clone(),limit,timeout).await,Err(error) if error.kind()==io::ErrorKind::InvalidInput));
                }
            } else {
                assert!(matches!(http3::openClient(client.clone(),8192,Duration::from_secs(1)).await,Err(error) if error.kind()==io::ErrorKind::InvalidInput));
                assert!(matches!(http3::openServer(peer.clone(),8192,Duration::from_secs(1)).await,Err(error) if error.kind()==io::ErrorKind::InvalidInput));
            }
            assert!(client.close_reason().is_none());
            assert!(peer.close_reason().is_none());
            assert!(tokio::time::timeout(Duration::from_millis(20),peer.accept_uni()).await.is_err());
            client.close(0u32.into(),b"done");
        }
    }).await.unwrap(); });
}

#[test]
fn nativeFieldSectionBudgetRejectsOversizedResponseHeaders() {
    runtime().block_on(async {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (_endpoint, _server, client, peer) = pair(b"h3").await;
            let native = peer.clone();
            let mut server = http3::openServer(peer, 8192, Duration::from_secs(1))
                .await
                .unwrap();
            let receiver = tokio::spawn(async move {
                let (_, mut stream) = server
                    .accept()
                    .await
                    .unwrap()
                    .unwrap()
                    .resolve_request()
                    .await
                    .unwrap();
                let result = stream
                    .send_response(
                        http::Response::builder()
                            .header("x-large", "x".repeat(256))
                            .body(())
                            .unwrap(),
                    )
                    .await;
                let rejected = matches!(
                    result,
                    Err(http3::h3::error::StreamError::HeaderTooBig { .. })
                );
                if rejected {
                    native.close(0u32.into(), b"header budget");
                } else {
                    result.unwrap();
                    native.closed().await;
                }
                rejected
            });
            let (mut driver, mut sender) =
                http3::openClient(client.clone(), 64, Duration::from_secs(1))
                    .await
                    .unwrap();
            let driving = tokio::spawn(async move {
                std::future::poll_fn(|context| driver.poll_close(context)).await
            });
            let mut stream = sender
                .send_request(
                    http::Request::builder()
                        .uri("https://localhost/test")
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            stream.finish().await.unwrap();
            let result = stream.recv_response().await;
            let clientRejected = matches!(
                result,
                Err(http3::h3::error::StreamError::HeaderTooBig { .. })
            );
            assert!(result.is_err());
            client.close(0u32.into(), b"done");
            assert!(receiver.await.unwrap() || clientRejected);
            drop(stream);
            drop(sender);
            driving.await.unwrap();
        })
        .await
        .unwrap();
    });
}
