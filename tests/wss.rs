#![cfg(all(feature = "websocket", feature = "tls"))]
#![allow(non_snake_case)]
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use std::{
    io::{self, Read},
    net::{TcpListener, TcpStream},
    sync::Arc,
    time::Duration,
};
use unifinet::protocols::{tls::rustls, websocket as ws};
fn timeout() -> Duration {
    Duration::from_secs(1)
}
fn config(trusted: bool) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    if trusted {
        roots
            .add(CertificateDer::from_pem_slice(include_bytes!("fixtures/ca.pem")).unwrap())
            .unwrap();
    }
    Arc::new(
        ClientConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth(),
    )
}
fn serverConfig() -> Arc<ServerConfig> {
    let mut config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from_pem_slice(include_bytes!("fixtures/localhost.pem")).unwrap()],
        PrivateKeyDer::from_pem_slice(include_bytes!("fixtures/localhost-key.pem")).unwrap(),
    )
    .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect_timeout(&listener.local_addr().unwrap(), timeout()).unwrap();
    // The successful connect has already queued the connection for this private listener.
    let peer = listener.accept().unwrap().0;
    peer.set_read_timeout(Some(timeout())).unwrap();
    peer.set_write_timeout(Some(timeout())).unwrap();
    (client, peer)
}
#[test]
fn privateTrustNameAndEncryptedExchangeWithoutGlobalProvider() {
    assert!(rustls::crypto::CryptoProvider::get_default().is_none());
    for (trusted, name, accepted, advertiseH1) in [
        (false, "localhost", false, false),
        (true, "wrong.invalid", false, false),
        (true, "localhost", true, false),
        (true, "localhost", true, true),
    ] {
        let (stream, peer) = pair();
        let serverConfig = serverConfig();
        let server = std::thread::spawn(move || {
            let secure = rustls::StreamOwned::new(
                rustls::ServerConnection::new(serverConfig).unwrap(),
                peer,
            );
            let result = ws::accept_with_config(secure, Some(ws::boundedConfig()));
            if !accepted {
                assert!(result.is_err());
                return;
            }
            let mut socket = result.unwrap();
            assert_eq!(socket.read().unwrap().into_text().unwrap(), "secure");
            socket.send(ws::Message::Text("verified".into())).unwrap();
        });
        let mut clientConfig = (*config(trusted)).clone();
        if advertiseH1 {
            clientConfig.alpn_protocols = vec![b"http/1.1".to_vec()];
        }
        let result = ws::openSecureClient(
            format!("wss://{name}/test"),
            stream,
            Arc::new(clientConfig),
            timeout(),
        );
        if accepted {
            let (mut socket, response) = result.unwrap();
            assert_eq!(response.status(), 101);
            match socket.get_ref() {
                ws::stream::MaybeTlsStream::Rustls(secure) => {
                    assert_eq!(secure.sock.read_timeout().unwrap(), Some(timeout()));
                    assert_eq!(secure.sock.write_timeout().unwrap(), Some(timeout()));
                    assert!(!secure.conn.peer_certificates().unwrap().is_empty());
                    assert_eq!(
                        secure.conn.alpn_protocol(),
                        if advertiseH1 {
                            Some(&b"http/1.1"[..])
                        } else {
                            None
                        }
                    );
                }
                _ => panic!("Secure client must never return plaintext"),
            }
            assert_eq!(socket.get_config().max_message_size, Some(4 * 1024 * 1024));
            socket.send(ws::Message::Text("secure".into())).unwrap();
            assert_eq!(socket.read().unwrap().into_text().unwrap(), "verified");
        } else {
            let error = result.unwrap_err();
            assert!(
                error
                    .get_ref()
                    .unwrap()
                    .downcast_ref::<ws::Error>()
                    .is_some()
            );
        }
        server.join().unwrap();
    }
    assert!(rustls::crypto::CryptoProvider::get_default().is_none());
}
#[test]
fn invalidDeadlineOrPlaintextUriClosesBeforeHandshakeBytes() {
    let config = config(true);
    for (uri, duration) in [
        ("wss://localhost/", Duration::ZERO),
        ("wss://localhost/", Duration::MAX),
        ("ws://localhost/", timeout()),
        ("http://localhost/", timeout()),
        ("", timeout()),
    ] {
        let (client, mut peer) = pair();
        let error = ws::openSecureClient(uri, client, config.clone(), duration).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0);
    }
}
#[test]
fn stalledTlsHandshakeReleasesNativePartialState() {
    let (client, mut peer) = pair();
    let server = std::thread::spawn(move || {
        let mut first = true;
        let mut count = 0;
        loop {
            let mut bytes = [0; 4096];
            match peer.read(&mut bytes) {
                Ok(0) => break,
                Ok(length) => {
                    if first {
                        assert_eq!(bytes[0], 22);
                        first = false;
                    }
                    count += length;
                    assert!(count <= 65536);
                }
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => break,
                Err(error) => panic!("Native connection remained open: {error}"),
            }
        }
        assert!(count > 0);
    });
    let error = ws::openSecureClient(
        "wss://localhost/",
        client,
        config(true),
        Duration::from_millis(30),
    )
    .unwrap_err();
    assert!(matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    ));
    server.join().unwrap();
}

#[test]
fn incompatibleAlpnIsRejectedBeforeTlsBytes() {
    for protocol in [b"h2".to_vec(), b"h3".to_vec(), Vec::new()] {
        let (client, mut peer) = pair();
        let mut config = (*config(true)).clone();
        config.alpn_protocols = vec![b"http/1.1".to_vec(), protocol];
        let error = ws::openSecureClient("wss://localhost/", client, Arc::new(config), timeout())
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0);
    }
}
