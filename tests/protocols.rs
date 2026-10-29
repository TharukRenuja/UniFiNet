#![allow(non_snake_case)]
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};
use unifinet::protocols::{tcp::connectTcp, udp::bindUdp};

fn deadline() -> Duration {
    Duration::from_secs(3)
}
fn acceptBounded(listener: TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let start = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                stream.set_read_timeout(Some(deadline())).unwrap();
                stream.set_write_timeout(Some(deadline())).unwrap();
                return stream;
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    && start.elapsed() < deadline() =>
            {
                thread::sleep(Duration::from_millis(5))
            }
            Err(error) => panic!("bounded accept: {error}"),
        }
    }
}

#[test]
fn tcpExchangeAndDeadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut stream = acceptBounded(listener);
        let mut data = [0; 4];
        stream.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"ping");
        stream.write_all(b"pong").unwrap();
    });
    let mut client = connectTcp(address, deadline()).unwrap();
    assert!(client.read_timeout().unwrap().is_some());
    assert!(client.write_timeout().unwrap().is_some());
    client.write_all(b"ping").unwrap();
    let mut data = [0; 4];
    client.read_exact(&mut data).unwrap();
    assert_eq!(&data, b"pong");
    server.join().unwrap();
    assert_eq!(
        connectTcp(address, Duration::ZERO).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
}

#[test]
fn udpExchangeAndDeadline() {
    let address: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let server = bindUdp(address, deadline()).unwrap();
    let client = bindUdp(address, deadline()).unwrap();
    client.connect(server.local_addr().unwrap()).unwrap();
    client.send(b"ping").unwrap();
    let mut data = [0; 16];
    let (length, peer) = server.recv_from(&mut data).unwrap();
    assert_eq!(&data[..length], b"ping");
    server.send_to(b"pong", peer).unwrap();
    let length = client.recv(&mut data).unwrap();
    assert_eq!(&data[..length], b"pong");
    client
        .set_read_timeout(Some(Duration::from_millis(30)))
        .unwrap();
    assert!(matches!(
        client.recv(&mut data).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ));
    assert_eq!(
        bindUdp(address, Duration::ZERO).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
}

#[cfg(feature = "http")]
#[test]
fn httpStatusAndTimeout() {
    use unifinet::protocols::http;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut stream = acceptBounded(listener);
        let mut data = [0; 1024];
        assert!(stream.read(&mut data).unwrap() > 0);
        stream
            .write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 7\r\nConnection: close\r\n\r\nmissing",
            )
            .unwrap();
    });
    let client = http::blocking::Client::builder()
        .no_proxy()
        .timeout(deadline())
        .build()
        .unwrap();
    let response = client.get(format!("http://{address}/")).send().unwrap();
    assert_eq!(response.status(), http::StatusCode::NOT_FOUND);
    assert!(response.error_for_status_ref().is_err());
    assert_eq!(response.text().unwrap(), "missing");
    server.join().unwrap();
    http::createBlockingClient(deadline()).unwrap();
    http::createClient(deadline()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let _stream = acceptBounded(listener);
        thread::sleep(Duration::from_millis(300));
    });
    let error = client
        .get(format!("http://{address}/"))
        .timeout(Duration::from_millis(50))
        .send()
        .unwrap_err();
    assert!(error.is_timeout());
    server.join().unwrap();
}

#[cfg(feature = "websocket")]
#[test]
fn websocketExchangeAndSizeLimit() {
    use unifinet::protocols::websocket as ws;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let config = ws::boundedConfig()
            .max_message_size(Some(8))
            .max_frame_size(Some(8));
        let mut socket = ws::accept_with_config(acceptBounded(listener), Some(config)).unwrap();
        let message = socket.read().unwrap();
        assert_eq!(message, ws::Message::Text("hello".into()));
        socket.send(message).unwrap();
        assert!(matches!(socket.read(), Err(ws::Error::Capacity(_))));
    });
    let stream = connectTcp(address, deadline()).unwrap();
    let (mut socket, response) = ws::client::client_with_config(
        format!("ws://{address}/"),
        stream,
        Some(ws::boundedConfig()),
    )
    .unwrap();
    assert_eq!(response.status().as_u16(), 101);
    socket.send(ws::Message::Text("hello".into())).unwrap();
    assert_eq!(socket.read().unwrap(), ws::Message::Text("hello".into()));
    socket
        .send(ws::Message::Binary(vec![42; 32].into()))
        .unwrap();
    server.join().unwrap();
}

#[cfg(feature = "http")]
#[test]
fn httpsValidatesCertificateTrust() {
    use rustls::{
        ServerConfig, ServerConnection, StreamOwned,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    };
    use std::sync::Arc;
    use unifinet::protocols::http;
    let certificate =
        CertificateDer::from_pem_slice(include_bytes!("fixtures/localhost.pem")).unwrap();
    let key = PrivateKeyDer::from_pem_slice(include_bytes!("fixtures/localhost-key.pem")).unwrap();
    let config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![certificate], key)
    .unwrap();
    for trusted in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let serverConfig = Arc::new(config.clone());
        let server = thread::spawn(move || {
            let mut stream = StreamOwned::new(
                ServerConnection::new(serverConfig).unwrap(),
                acceptBounded(listener),
            );
            let mut data = [0; 1024];
            if trusted {
                assert!(stream.read(&mut data).unwrap() > 0);
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .unwrap();
            } else {
                assert!(stream.read(&mut data).is_err());
            }
        });
        let mut builder = http::blocking::Client::builder()
            .no_proxy()
            .timeout(deadline());
        if trusted {
            builder = builder
                .tls_certs_only([
                    http::Certificate::from_pem(include_bytes!("fixtures/ca.pem")).unwrap(),
                ]);
        }
        let result = builder
            .build()
            .unwrap()
            .get(format!("https://{address}/"))
            .send();
        if trusted {
            assert_eq!(result.unwrap().text().unwrap(), "ok");
        } else {
            assert!(result.unwrap_err().is_connect());
        }
        server.join().unwrap();
    }
}
