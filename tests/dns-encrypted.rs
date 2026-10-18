#![cfg(feature = "dnsTls")]
#![allow(non_snake_case)]
use rustls::{
    ClientConfig, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use unifinet::protocols::dns::{
    self,
    config::{NameServerConfig, ResolverConfig},
    proto::{
        op::Message,
        rr::{Name, RData, Record, RecordType, rdata::A},
    },
};

fn timeout() -> Duration {
    Duration::from_secs(3)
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
fn privateTrust() -> ClientConfig {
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
fn response(bytes: &[u8]) -> Vec<u8> {
    let request = Message::from_vec(bytes).unwrap();
    let mut response = Message::response(request.metadata.id, request.metadata.op_code);
    response.metadata.recursion_available = true;
    response.queries = request.queries.clone();
    response.add_answer(Record::from_rdata(
        request.queries[0].name().clone(),
        60,
        RData::A(A("192.0.2.123".parse().unwrap())),
    ));
    response.to_vec().unwrap()
}
fn acceptBounded(listener: TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let start = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_read_timeout(Some(timeout())).unwrap();
                stream.set_write_timeout(Some(timeout())).unwrap();
                return stream;
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    && start.elapsed() < timeout() =>
            {
                thread::sleep(Duration::from_millis(5))
            }
            Err(error) => panic!("bounded accept: {error}"),
        }
    }
}
#[test]
fn dotRequiresTrustedCertificateAndMatchingName() {
    for (trusted, serverName) in [
        (false, "localhost"),
        (true, "wrong.example"),
        (true, "localhost"),
    ] {
        let accepted = trusted && serverName == "localhost";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut stream = StreamOwned::new(
                ServerConnection::new(Arc::new(serverConfig())).unwrap(),
                acceptBounded(listener),
            );
            let mut prefix = [0; 2];
            let read = stream.read_exact(&mut prefix);
            if !accepted {
                assert!(read.is_err());
                return;
            }
            read.unwrap();
            let mut bytes = vec![0; u16::from_be_bytes(prefix) as usize];
            stream.read_exact(&mut bytes).unwrap();
            let bytes = response(&bytes);
            stream
                .write_all(&(bytes.len() as u16).to_be_bytes())
                .unwrap();
            stream.write_all(&bytes).unwrap();
        });
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let mut upstream = NameServerConfig::tls(address.ip(), Arc::from(serverName));
                upstream.connections[0].port = address.port();
                let builder = dns::resolverBuilder(
                    ResolverConfig::from_name_servers(vec![upstream]),
                    timeout(),
                )
                .unwrap();
                let resolver = if trusted {
                    builder.with_tls_config(privateTrust()).build()
                } else {
                    builder.build()
                }
                .unwrap();
                let result = dns::queryRecords(
                    &resolver,
                    Name::from_ascii("test.example.").unwrap(),
                    RecordType::A,
                    timeout(),
                )
                .await;
                if accepted {
                    assert_eq!(
                        result.unwrap().answers()[0].data,
                        RData::A(A("192.0.2.123".parse().unwrap()))
                    );
                } else {
                    assert!(result.is_err());
                }
            });
        server.join().unwrap();
    }
}

#[cfg(feature = "dnsHttps")]
#[test]
fn dohUsesAuthenticatedHttp2AndRejectsInvalidContentType() {
    use bytes::Bytes;
    for (trusted, contentType) in [
        (true, "application/dns-message"),
        (false, "application/dns-message"),
        (true, "text/plain"),
    ] {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap();
                let mut tlsConfig = serverConfig();
                tlsConfig.alpn_protocols = vec![b"h2".to_vec()];
                let server = tokio::spawn(async move {
                    let operation = async {
                        let (stream, _) = listener.accept().await.unwrap();
                        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tlsConfig))
                            .accept(stream)
                            .await;
                        if !trusted {
                            assert!(tls.is_err());
                            return;
                        }
                        let mut connection = h2::server::handshake(tls.unwrap()).await.unwrap();
                        let (mut request, mut sender) = connection.accept().await.unwrap().unwrap();
                        assert_eq!(request.method(), http::Method::POST);
                        assert_eq!(request.uri().path(), "/dns-query");
                        assert_eq!(request.headers()["content-type"], "application/dns-message");
                        let mut bytes = Vec::new();
                        while let Some(data) = request.body_mut().data().await {
                            let data = data.unwrap();
                            assert!(bytes.len() + data.len() <= 4096);
                            bytes.extend_from_slice(&data);
                            request
                                .body_mut()
                                .flow_control()
                                .release_capacity(data.len())
                                .unwrap();
                        }
                        let reply = http::Response::builder()
                            .status(200)
                            .header("content-type", contentType)
                            .body(())
                            .unwrap();
                        let mut body = sender.send_response(reply, false).unwrap();
                        body.send_data(Bytes::from(response(&bytes)), true).unwrap();
                        connection.graceful_shutdown();
                        let _ =
                            std::future::poll_fn(|context| connection.poll_closed(context)).await;
                    };
                    tokio::time::timeout(timeout(), operation).await.unwrap();
                });
                let mut upstream = NameServerConfig::https(
                    address.ip(),
                    Arc::from("localhost"),
                    Some(Arc::from("/dns-query")),
                );
                upstream.connections[0].port = address.port();
                let builder = dns::resolverBuilder(
                    ResolverConfig::from_name_servers(vec![upstream]),
                    timeout(),
                )
                .unwrap();
                let resolver = if trusted {
                    builder.with_tls_config(privateTrust()).build()
                } else {
                    builder.build()
                }
                .unwrap();
                let result = dns::queryRecords(
                    &resolver,
                    Name::from_ascii("test.example.").unwrap(),
                    RecordType::A,
                    timeout(),
                )
                .await;
                if trusted && contentType == "application/dns-message" {
                    assert_eq!(
                        result.unwrap().answers()[0].data,
                        RData::A(A("192.0.2.123".parse().unwrap()))
                    );
                } else {
                    assert!(result.is_err());
                }
                drop(resolver);
                server.await.unwrap();
            });
    }
}
