#![cfg(feature = "http")]
#![allow(non_snake_case)]
use std::{
    io::{self, Read, Write},
    net::TcpListener,
    thread,
    time::{Duration, Instant},
};
use unifinet::protocols::http as client;
fn serve(reply: &'static [u8], delayed: bool) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let peer = thread::spawn(move || {
        let start = Instant::now();
        let mut socket = loop {
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        && start.elapsed() < Duration::from_secs(3) =>
                {
                    thread::sleep(Duration::from_millis(1))
                }
                Err(error) => panic!("bounded HTTP fixture accept: {error}"),
            }
        };
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut request = Vec::new();
        let mut bytes = [0; 1024];
        while !request.ends_with(b"\r\n\r\n") {
            let length = socket.read(&mut bytes).unwrap();
            assert!(length > 0 && request.len() + length <= 8192);
            request.extend_from_slice(&bytes[..length]);
        }
        socket.write_all(reply).unwrap();
        if delayed {
            thread::sleep(Duration::from_millis(150));
            let _ = socket.write_all(b"slow");
        }
    });
    (format!("http://{address}/"), peer)
}
fn cases() -> Vec<(&'static [u8], usize, bool)> {
    vec![
        (b"HTTP/1.1 418 Test\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntest",4,true),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntest",3,false),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nte\r\n2\r\nst\r\n0\r\n\r\n",4,true),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nte\r\n2\r\nst\r\n0\r\n\r\n",3,false),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",0,true),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntest",usize::MAX,true),
    ]
}
#[test]
fn blockingBodyBoundsAndNativeTruncationErrors() {
    let http = client::blocking::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    for (reply, limit, accepted) in cases() {
        let (url, peer) = serve(reply, false);
        let result =
            client::readBlockingBody(http.get(url).send().unwrap(), limit, Duration::from_secs(1));
        if accepted {
            assert_eq!(
                result.unwrap(),
                if limit == 0 {
                    b"".as_slice()
                } else {
                    b"test".as_slice()
                }
            );
        } else {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
        peer.join().unwrap();
    }
    let (url, peer) = serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\ntest",
        false,
    );
    assert!(
        client::readBlockingBody(http.get(url).send().unwrap(), 8, Duration::from_secs(1))
            .unwrap_err()
            .get_ref()
            .is_some()
    );
    peer.join().unwrap();
}
#[test]
fn asyncBodyBoundsAndNativeTruncationErrors() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let http = client::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(2))
                .build()
                .unwrap();
            for (reply, limit, accepted) in cases() {
                let (url, peer) = serve(reply, false);
                let result = client::readBody(
                    http.get(url).send().await.unwrap(),
                    limit,
                    Duration::from_secs(1),
                )
                .await;
                if accepted {
                    assert_eq!(
                        result.unwrap(),
                        if limit == 0 {
                            b"".as_slice()
                        } else {
                            b"test".as_slice()
                        }
                    );
                } else {
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
                }
                peer.join().unwrap();
            }
            let (url, peer) = serve(
                b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\ntest",
                false,
            );
            let error = client::readBody(
                http.get(url).send().await.unwrap(),
                8,
                Duration::from_secs(1),
            )
            .await
            .unwrap_err();
            assert!(error.get_ref().unwrap().is::<client::Error>());
            peer.join().unwrap();
        });
}
#[test]
fn bodyDeadlineIncludesSlowNativeReadsAndInvalidInput() {
    let http = client::blocking::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let (url, peer) = serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n",
        true,
    );
    let response = http.get(url).send().unwrap();
    assert_eq!(
        client::readBlockingBody(response, 4, Duration::from_millis(20))
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    peer.join().unwrap();
    for timeout in [Duration::ZERO, Duration::MAX] {
        let response = client::blocking::Response::from(http::Response::new("test"));
        assert_eq!(
            client::readBlockingBody(response, 4, timeout)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let http = client::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(2))
                .build()
                .unwrap();
            let (url, peer) = serve(
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n",
                true,
            );
            let response = http.get(url).send().await.unwrap();
            assert_eq!(
                client::readBody(response, 4, Duration::from_millis(20))
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::TimedOut
            );
            peer.join().unwrap();
            for timeout in [Duration::ZERO, Duration::MAX] {
                let response = client::Response::from(http::Response::new("test"));
                assert_eq!(
                    client::readBody(response, 4, timeout)
                        .await
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::InvalidInput
                );
            }
        });
}
