#![cfg(feature = "framing")]
#![allow(non_snake_case)]
use std::{io, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use unifinet::protocols::framing::newFramedStream;
fn run(task: impl std::future::Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(task);
}
#[test]
fn splitInputAndEmptyFramesPreserveBoundaries() {
    run(async {
        let (client, mut peer) = tokio::io::duplex(8);
        let producer = tokio::spawn(async move {
            peer.write_all(&64u32.to_be_bytes()).await.unwrap();
            peer.write_all(&[7; 64]).await.unwrap();
            peer.write_all(&0u32.to_be_bytes()).await.unwrap();
        });
        let mut stream = newFramedStream(client, 128).unwrap();
        assert_eq!(
            stream.readFrame(Duration::from_secs(1)).await.unwrap(),
            [7; 64]
        );
        assert!(
            stream
                .readFrame(Duration::from_secs(1))
                .await
                .unwrap()
                .is_empty()
        );
        producer.await.unwrap();
    });
}
#[test]
fn hostileOrTruncatedInputClosesTheStream() {
    run(async {
        for header in [Some(129u32), None] {
            let (client, mut peer) = tokio::io::duplex(8);
            peer.write_all(&header.unwrap_or(8).to_be_bytes())
                .await
                .unwrap();
            if header.is_none() {
                peer.write_all(&[1, 2]).await.unwrap();
                peer.shutdown().await.unwrap();
            }
            let mut stream = newFramedStream(client, 128).unwrap();
            assert_eq!(
                stream
                    .readFrame(Duration::from_secs(1))
                    .await
                    .unwrap_err()
                    .kind(),
                if header.is_some() {
                    io::ErrorKind::InvalidData
                } else {
                    io::ErrorKind::UnexpectedEof
                }
            );
            assert_eq!(
                stream
                    .readFrame(Duration::from_secs(1))
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::NotConnected
            );
            let mut byte = [0];
            assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
        }
    });
}
#[test]
fn timeoutAndCallerCancellationCannotResumePartialReads() {
    run(async {
        for cancel in [false, true] {
            let (client, mut peer) = tokio::io::duplex(8);
            peer.write_all(&[0, 0]).await.unwrap();
            let mut stream = newFramedStream(client, 128).unwrap();
            if cancel {
                assert!(
                    tokio::time::timeout(
                        Duration::from_millis(20),
                        stream.readFrame(Duration::from_secs(1))
                    )
                    .await
                    .is_err()
                );
            } else {
                assert_eq!(
                    stream
                        .readFrame(Duration::from_millis(20))
                        .await
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::TimedOut
                );
            }
            assert_eq!(
                stream
                    .writeFrame(&[], Duration::from_secs(1))
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::NotConnected
            );
            let mut byte = [0];
            assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
        }
    });
}
#[test]
fn writeBackpressureFailureClosesButCallerValidationPreserves() {
    run(async {
        let (client, mut peer) = tokio::io::duplex(4);
        let mut stream = newFramedStream(client, 8).unwrap();
        assert_eq!(
            stream
                .writeFrame(&[0; 9], Duration::from_secs(1))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            stream
                .writeFrame(&[], Duration::ZERO)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            stream
                .writeFrame(&[7; 8], Duration::from_millis(20))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            stream
                .writeFrame(&[], Duration::from_secs(1))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
        let mut received = Vec::new();
        peer.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, 8u32.to_be_bytes());
    });
}
#[test]
fn nativeTcpRequestResponse() {
    run(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (transport, _) = listener.accept().await.unwrap();
            let mut framed = newFramedStream(transport, 128).unwrap();
            assert_eq!(
                framed.readFrame(Duration::from_secs(1)).await.unwrap(),
                [1, 2, 3]
            );
            framed
                .writeFrame(&[4, 5], Duration::from_secs(1))
                .await
                .unwrap();
        });
        let transport = tokio::net::TcpStream::connect(address).await.unwrap();
        let mut framed = newFramedStream(transport, 128).unwrap();
        framed
            .writeFrame(&[1, 2, 3], Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(
            framed.readFrame(Duration::from_secs(1)).await.unwrap(),
            [4, 5]
        );
        server.await.unwrap();
    });
}

#[cfg(unix)]
#[test]
fn nativeUnixSocketFraming() {
    run(async {
        let (client, server) = tokio::net::UnixStream::pair().unwrap();
        let peer = tokio::spawn(async move {
            let mut stream = newFramedStream(server, 64).unwrap();
            assert_eq!(stream.readFrame(Duration::from_secs(1)).await.unwrap(), [9]);
            stream
                .writeFrame(&[8], Duration::from_secs(1))
                .await
                .unwrap();
            assert!(
                stream
                    .readFrame(Duration::from_secs(1))
                    .await
                    .unwrap()
                    .is_empty()
            );
        });
        let mut stream = newFramedStream(client, 64).unwrap();
        stream
            .writeFrame(&[9], Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(stream.readFrame(Duration::from_secs(1)).await.unwrap(), [8]);
        stream
            .writeFrame(&[], Duration::from_secs(1))
            .await
            .unwrap();
        peer.await.unwrap();
    });
}
#[cfg(windows)]
#[test]
fn nativeNamedPipeFraming() {
    use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};
    run(async {
        let name = format!(
            r"\\.\pipe\unifinetFrame{}{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create(&name)
            .unwrap();
        let peer = tokio::spawn(async move {
            server.connect().await.unwrap();
            let mut stream = newFramedStream(server, 64).unwrap();
            assert_eq!(stream.readFrame(Duration::from_secs(1)).await.unwrap(), [9]);
            stream
                .writeFrame(&[8], Duration::from_secs(1))
                .await
                .unwrap();
            assert!(
                stream
                    .readFrame(Duration::from_secs(1))
                    .await
                    .unwrap()
                    .is_empty()
            );
        });
        let client = ClientOptions::new().open(&name).unwrap();
        let mut stream = newFramedStream(client, 64).unwrap();
        stream
            .writeFrame(&[9], Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(stream.readFrame(Duration::from_secs(1)).await.unwrap(), [8]);
        stream
            .writeFrame(&[], Duration::from_secs(1))
            .await
            .unwrap();
        peer.await.unwrap();
    });
}
