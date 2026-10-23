#![cfg(feature = "smtp")]
#![allow(non_snake_case)]
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    sync::Arc,
    time::Duration,
};
use unifinet::protocols::{
    smtp::{
        createSmtpClient,
        lettre::transport::smtp::client::{Certificate, CertificateStore, Tls, TlsParameters},
    },
    tls::rustls::{
        self,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};
fn parameters(trusted: bool) -> TlsParameters {
    let mut builder =
        TlsParameters::builder("localhost".into()).certificate_store(CertificateStore::None);
    if trusted {
        builder = builder.add_root_certificate(
            Certificate::from_pem(include_bytes!("fixtures/ca.pem")).unwrap(),
        );
    }
    builder.build_rustls().unwrap()
}
#[test]
fn rejectsDowngradeAndInvalidIdentityWithoutConnecting() {
    assert!(createSmtpClient("localhost", 1, Duration::from_secs(1), Tls::None, None).is_err());
    assert!(
        createSmtpClient(
            "localhost",
            1,
            Duration::from_secs(1),
            Tls::Opportunistic(parameters(true)),
            None
        )
        .is_err()
    );
    assert!(
        createSmtpClient(
            "other.invalid",
            1,
            Duration::from_secs(1),
            Tls::Wrapper(parameters(true)),
            None
        )
        .is_err()
    );
    assert!(
        createSmtpClient(
            "localhost",
            0,
            Duration::from_secs(1),
            Tls::Wrapper(parameters(true)),
            None
        )
        .is_err()
    );
    assert!(
        createSmtpClient(
            "localhost",
            1,
            Duration::ZERO,
            Tls::Wrapper(parameters(true)),
            None
        )
        .is_err()
    );
    let client = createSmtpClient(
        "localhost",
        1,
        Duration::from_secs(1),
        Tls::Wrapper(parameters(true)),
        None,
    )
    .unwrap();
    drop(client);
}
#[test]
fn implicitTlsTrustAndNoop() {
    for trusted in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = rustls::ServerConfig::builder_with_provider(Arc::new(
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
        let peer = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut tls = rustls::StreamOwned::new(
                rustls::ServerConnection::new(Arc::new(server)).unwrap(),
                stream,
            );
            if !trusted {
                let mut byte = [0];
                assert!(tls.read(&mut byte).is_err());
                return;
            }
            tls.write_all(b"220 localhost fixture\r\n").unwrap();
            tls.flush().unwrap();
            let mut reader = BufReader::new(tls);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(line.starts_with("EHLO "));
            reader.get_mut().write_all(b"250 localhost\r\n").unwrap();
            reader.get_mut().flush().unwrap();
            line.clear();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line, "NOOP\r\n");
            reader.get_mut().write_all(b"250 ok\r\n").unwrap();
            reader.get_mut().flush().unwrap();
            line.clear();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line, "QUIT\r\n");
            reader.get_mut().write_all(b"221 bye\r\n").unwrap();
            reader.get_mut().flush().unwrap();
        });
        let client = createSmtpClient(
            "localhost",
            port,
            Duration::from_secs(2),
            Tls::Wrapper(parameters(trusted)),
            None,
        )
        .unwrap();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let result = tokio::time::timeout(Duration::from_secs(3), client.test_connection())
                    .await
                    .unwrap();
                if trusted {
                    assert!(result.unwrap());
                } else {
                    assert!(result.is_err());
                }
            });
        peer.join().unwrap();
    }
}

#[test]
fn missingStartTlsFailsBeforeCredentials() {
    use unifinet::protocols::smtp::lettre::transport::smtp::authentication::Credentials;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let peer = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut reader = BufReader::new(stream);
        reader
            .get_mut()
            .write_all(b"220 localhost fixture\r\n")
            .unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.starts_with("EHLO "));
        reader
            .get_mut()
            .write_all(b"250-localhost\r\n250 AUTH PLAIN\r\n")
            .unwrap();
        let mut byte = [0];
        assert_eq!(
            reader.read(&mut byte).unwrap(),
            0,
            "SMTP must close before AUTH without mandatory TLS"
        );
    });
    let client = createSmtpClient(
        "localhost",
        port,
        Duration::from_secs(2),
        Tls::Required(parameters(true)),
        Some(Credentials::new("fixture".into(), "local-only".into())),
    )
    .unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            assert!(
                tokio::time::timeout(Duration::from_secs(3), client.test_connection())
                    .await
                    .unwrap()
                    .is_err()
            );
        });
    peer.join().unwrap();
}
