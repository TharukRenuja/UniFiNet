#![cfg(feature = "websocketAsync")]
#![allow(non_snake_case)]
use asynchronous::futures_util::{SinkExt, StreamExt, future::join};
use std::{future::Future, io, time::Duration};
use tokio::io::AsyncReadExt;
use unifinet::protocols::websocket::{self as ws, asynchronous};
use ws::client::IntoClientRequest;
use ws::handshake::server::{NoCallback, Request, Response};
fn run(future: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(5), future)
                .await
                .unwrap();
        });
}
fn timeout() -> Duration {
    Duration::from_secs(1)
}
#[test]
fn headerPolicyAndNativeExchange() {
    run(async {
        for (origin, authorization, accepted) in [
            ("https://other.invalid", "Bearer fixture", false),
            ("https://allowed.invalid", "Bearer wrong", false),
            ("https://allowed.invalid", "Bearer fixture", true),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = async {
                let (stream, _) = listener.accept().await.unwrap();
                #[expect(
                    clippy::result_large_err,
                    reason = "Tungstenite Callback requires its native ErrorResponse by value"
                )]
                let policy = |request: &Request, mut response: Response| {
                    if request
                        .headers()
                        .get("origin")
                        .is_some_and(|value| value == "https://allowed.invalid")
                        && request
                            .headers()
                            .get("authorization")
                            .is_some_and(|value| value == "Bearer fixture")
                    {
                        response
                            .headers_mut()
                            .insert("sec-websocket-protocol", "unifinet.test".parse().unwrap());
                        Ok(response)
                    } else {
                        Err(ws::http::Response::builder()
                            .status(403)
                            .body(Some("Denied".to_owned()))
                            .unwrap())
                    }
                };
                let result = asynchronous::openServer(stream, policy, timeout()).await;
                if !accepted {
                    assert!(result.is_err());
                    return;
                }
                let mut socket = result.unwrap();
                assert_eq!(socket.get_config().max_message_size, Some(4 * 1024 * 1024));
                assert_eq!(
                    socket.next().await.unwrap().unwrap().into_text().unwrap(),
                    "ping"
                );
                socket.send(ws::Message::Text("pong".into())).await.unwrap();
                socket.close(None).await.unwrap();
            };
            let client = async {
                let stream = tokio::net::TcpStream::connect(address).await.unwrap();
                let mut request = format!("ws://{address}/test")
                    .into_client_request()
                    .unwrap();
                request
                    .headers_mut()
                    .insert("origin", origin.parse().unwrap());
                request
                    .headers_mut()
                    .insert("authorization", authorization.parse().unwrap());
                request
                    .headers_mut()
                    .insert("sec-websocket-protocol", "unifinet.test".parse().unwrap());
                let result = asynchronous::openClient(request, stream, timeout()).await;
                if !accepted {
                    let error = result.unwrap_err();
                    let native = error
                        .get_ref()
                        .unwrap()
                        .downcast_ref::<ws::Error>()
                        .unwrap();
                    assert!(
                        matches!(native, ws::Error::Http(response) if response.status() == 403)
                    );
                    return;
                }
                let (mut socket, response) = result.unwrap();
                assert_eq!(response.status(), 101);
                assert_eq!(
                    response.headers()["sec-websocket-protocol"],
                    "unifinet.test"
                );
                assert_eq!(socket.get_config().max_frame_size, Some(1024 * 1024));
                socket.send(ws::Message::Text("ping".into())).await.unwrap();
                assert_eq!(
                    socket.next().await.unwrap().unwrap().into_text().unwrap(),
                    "pong"
                );
                assert!(matches!(
                    socket.next().await.unwrap().unwrap(),
                    ws::Message::Close(_)
                ));
            };
            join(server, client).await;
        }
    });
}
#[test]
fn bothHandshakeRolesRetainIncomingFrameLimit() {
    run(async {
        for clientSends in [true, false] {
            let (clientStream, serverStream) = tokio::io::duplex(65536);
            let server = async {
                let mut socket = asynchronous::openServer(serverStream, NoCallback, timeout())
                    .await
                    .unwrap();
                if clientSends {
                    assert!(matches!(
                        socket.next().await.unwrap().unwrap_err(),
                        ws::Error::Capacity(_)
                    ));
                } else {
                    let _ = socket
                        .send(ws::Message::Binary(vec![0; 1024 * 1024 + 1].into()))
                        .await;
                }
            };
            let client = async {
                let (mut socket, _) =
                    asynchronous::openClient("ws://localhost/test", clientStream, timeout())
                        .await
                        .unwrap();
                if clientSends {
                    let _ = socket
                        .send(ws::Message::Binary(vec![0; 1024 * 1024 + 1].into()))
                        .await;
                } else {
                    assert!(matches!(
                        socket.next().await.unwrap().unwrap_err(),
                        ws::Error::Capacity(_)
                    ));
                }
            };
            join(server, client).await;
        }
    });
}
#[test]
fn invalidDeadlinesTimeoutAndCancellationReleaseStreams() {
    run(async {
        for duration in [Duration::ZERO, Duration::MAX] {
            let (stream, mut peer) = tokio::io::duplex(65536);
            assert_eq!(
                asynchronous::openServer(stream, NoCallback, duration)
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
            let (stream, mut peer) = tokio::io::duplex(65536);
            assert_eq!(
                asynchronous::openClient("ws://localhost/", stream, duration)
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
        }
        let (stream, mut peer) = tokio::io::duplex(65536);
        assert_eq!(
            asynchronous::openServer(stream, NoCallback, Duration::from_millis(20))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
        let (stream, mut peer) = tokio::io::duplex(65536);
        assert_eq!(
            asynchronous::openClient("ws://localhost/", stream, Duration::from_millis(20))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        let mut sent = Vec::new();
        peer.read_to_end(&mut sent).await.unwrap();
        assert!(sent.starts_with(b"GET / HTTP/1.1\r\n") && sent.ends_with(b"\r\n\r\n"));
        use std::task::{Context, Waker};
        let (stream, mut peer) = tokio::io::duplex(65536);
        let mut attempt = Box::pin(asynchronous::openClient(
            "ws://localhost/",
            stream,
            timeout(),
        ));
        assert!(
            attempt
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        drop(attempt);
        let mut sent = Vec::new();
        peer.read_to_end(&mut sent).await.unwrap();
        assert!(sent.starts_with(b"GET / HTTP/1.1\r\n"));
        let (stream, mut peer) = tokio::io::duplex(65536);
        let mut attempt = Box::pin(asynchronous::openServer(stream, NoCallback, timeout()));
        assert!(
            attempt
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        drop(attempt);
        assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
    });
}

#[test]
fn lateHeaderPolicyCannotReturnSuccessfulServerSession() {
    run(async {
        let (clientStream, serverStream) = tokio::io::duplex(65536);
        let server = async {
            #[expect(
                clippy::result_large_err,
                reason = "Tungstenite Callback requires its native ErrorResponse by value"
            )]
            let policy = |_request: &Request, response: Response| {
                std::thread::sleep(Duration::from_millis(50));
                Ok(response)
            };
            let error = asynchronous::openServer(serverStream, policy, Duration::from_millis(20))
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        };
        let client = async {
            let (mut socket, response) =
                asynchronous::openClient("ws://localhost/", clientStream, timeout())
                    .await
                    .unwrap();
            // The upgrade response may already be on the wire despite the server's late failure.
            assert_eq!(response.status(), 101);
            assert!(socket.next().await.is_none_or(|message| message.is_err()));
        };
        join(server, client).await;
    });
}

#[cfg(feature = "tls")]
#[test]
fn authenticatedTlsCompositionAndCertificateRejection() {
    use std::sync::Arc;
    use tls::rustls::{
        ClientConfig, RootCertStore, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    };
    use unifinet::protocols::tls;
    run(async {
        for (trusted, name) in [
            (false, "localhost"),
            (true, "wrong.invalid"),
            (true, "localhost"),
        ] {
            let mut roots = RootCertStore::empty();
            if trusted {
                roots
                    .add(CertificateDer::from_pem_slice(include_bytes!("fixtures/ca.pem")).unwrap())
                    .unwrap();
            }
            let clientConfig = ClientConfig::builder_with_provider(Arc::new(
                tls::rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
            let serverConfig = ServerConfig::builder_with_provider(Arc::new(
                tls::rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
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
            let accepted = trusted && name == "localhost";
            let server = async {
                let (stream, _) = listener.accept().await.unwrap();
                let result = tls::acceptTls(stream, Arc::new(serverConfig), timeout()).await;
                if !accepted {
                    assert!(result.is_err());
                    return;
                }
                let mut socket = asynchronous::openServer(result.unwrap(), NoCallback, timeout())
                    .await
                    .unwrap();
                assert_eq!(
                    socket.next().await.unwrap().unwrap().into_text().unwrap(),
                    "secure"
                );
                socket
                    .send(ws::Message::Text("verified".into()))
                    .await
                    .unwrap();
            };
            let client = async {
                let result =
                    tls::connectTls(address, name, Arc::new(clientConfig), timeout()).await;
                if !accepted {
                    assert!(result.is_err());
                    return;
                }
                let (mut socket, response) = asynchronous::openClient(
                    format!("wss://localhost:{}/test", address.port()),
                    result.unwrap(),
                    timeout(),
                )
                .await
                .unwrap();
                assert_eq!(response.status(), 101);
                socket
                    .send(ws::Message::Text("secure".into()))
                    .await
                    .unwrap();
                assert_eq!(
                    socket.next().await.unwrap().unwrap().into_text().unwrap(),
                    "verified"
                );
            };
            join(server, client).await;
        }
    });
}
