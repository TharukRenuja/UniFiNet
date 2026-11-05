#![cfg(feature = "smtp")]
#![allow(non_snake_case)]
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    sync::Arc,
    time::{Duration, Instant},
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
fn acceptBounded(listener: TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                return stream;
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("SMTP fixture accept failed: {error}"),
        }
    }
}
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
            let stream = acceptBounded(listener);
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
        let stream = acceptBounded(listener);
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

#[test]
fn startTlsAuthenticatesOnlyAfterUpgradeAndSubmitsLocally() {
    use unifinet::protocols::smtp::lettre::{
        AsyncTransport, address::Envelope, transport::smtp::authentication::Credentials,
    };
    for acknowledge in [true, false] {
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
        let (dataSent, dataReceived) = tokio::sync::oneshot::channel();
        let peer = std::thread::spawn(move || {
            let stream = acceptBounded(listener);
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut plain = BufReader::new(stream);
            plain
                .get_mut()
                .write_all(b"220 localhost fixture\r\n")
                .unwrap();
            let mut line = String::new();
            plain.read_line(&mut line).unwrap();
            assert!(line.starts_with("EHLO "));
            plain
                .get_mut()
                .write_all(b"250-localhost\r\n250-STARTTLS\r\n250 AUTH PLAIN\r\n")
                .unwrap();
            line.clear();
            plain.read_line(&mut line).unwrap();
            assert_eq!(line, "STARTTLS\r\n");
            plain.get_mut().write_all(b"220 begin TLS\r\n").unwrap();
            assert!(plain.buffer().is_empty());
            let tls = rustls::StreamOwned::new(
                rustls::ServerConnection::new(Arc::new(server)).unwrap(),
                plain.into_inner(),
            );
            let mut encrypted = BufReader::new(tls);
            line.clear();
            encrypted.read_line(&mut line).unwrap();
            assert!(line.starts_with("EHLO "));
            encrypted
                .get_mut()
                .write_all(b"250-localhost\r\n250 AUTH PLAIN\r\n")
                .unwrap();
            encrypted.get_mut().flush().unwrap();
            line.clear();
            encrypted.read_line(&mut line).unwrap();
            assert!(line.starts_with("AUTH PLAIN "));
            encrypted.get_mut().write_all(b"235 accepted\r\n").unwrap();
            encrypted.get_mut().flush().unwrap();
            for (expected, reply) in [
                (
                    "MAIL FROM:<sender@example.invalid>\r\n",
                    "250 sender accepted\r\n",
                ),
                (
                    "RCPT TO:<receiver@example.invalid>\r\n",
                    "250 recipient accepted\r\n",
                ),
                ("DATA\r\n", "354 send fixture\r\n"),
            ] {
                line.clear();
                encrypted.read_line(&mut line).unwrap();
                assert_eq!(line, expected);
                encrypted.get_mut().write_all(reply.as_bytes()).unwrap();
                encrypted.get_mut().flush().unwrap();
            }
            let mut contents = Vec::new();
            loop {
                line.clear();
                encrypted.read_line(&mut line).unwrap();
                if line == ".\r\n" {
                    break;
                }
                assert!(!line.is_empty());
                contents.extend_from_slice(line.as_bytes());
                assert!(contents.len() <= 1024);
            }
            // Native message_iter appends CRLF before the DATA terminator.
            assert!(contents == b"Subject: local fixture\r\n\r\nfixture body\r\n\r\n");
            if !acknowledge {
                dataSent.send(()).unwrap();
                let mut byte = [0];
                match encrypted.read(&mut byte) {
                    Ok(0) => {}
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::UnexpectedEof
                                | std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionAborted
                        ) => {}
                    _ => {
                        panic!("Expected caller cancellation to close the pending SMTP connection")
                    }
                }
                return;
            }
            encrypted
                .get_mut()
                .write_all(b"250 locally accepted\r\n")
                .unwrap();
            encrypted.get_mut().flush().unwrap();
            line.clear();
            encrypted.read_line(&mut line).unwrap();
            assert_eq!(line, "QUIT\r\n");
            encrypted.get_mut().write_all(b"221 bye\r\n").unwrap();
            encrypted.get_mut().flush().unwrap();
        });
        let client = createSmtpClient(
            "localhost",
            port,
            Duration::from_secs(2),
            Tls::Required(parameters(true)),
            Some(Credentials::new("fixture".into(), "local-only".into())),
        )
        .unwrap();
        let envelope = Envelope::new(
            Some("sender@example.invalid".parse().unwrap()),
            vec!["receiver@example.invalid".parse().unwrap()],
        )
        .unwrap();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let sending =
                    client.send_raw(&envelope, b"Subject: local fixture\r\n\r\nfixture body\r\n");
                tokio::pin!(sending);
                if acknowledge {
                    let result = tokio::time::timeout(Duration::from_secs(5), &mut sending).await;
                    assert!(result.unwrap().unwrap().is_positive());
                } else {
                    let mut dataReceived = std::pin::pin!(dataReceived);
                    tokio::time::timeout(
                        Duration::from_secs(5),
                        std::future::poll_fn(|context| {
                            use std::future::Future;
                            if let std::task::Poll::Ready(result) =
                                dataReceived.as_mut().poll(context)
                            {
                                result.unwrap();
                                return std::task::Poll::Ready(());
                            }
                            assert!(
                                sending.as_mut().poll(context).is_pending(),
                                "SMTP submission finished before the server DATA checkpoint"
                            );
                            std::task::Poll::Pending
                        }),
                    )
                    .await
                    .unwrap();

                    assert!(
                        tokio::time::timeout(Duration::from_millis(200), &mut sending)
                            .await
                            .is_err(),
                        "Server received DATA but withheld its final acknowledgment"
                    );
                }
            });
        peer.join().unwrap();
    }
}
