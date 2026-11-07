#![cfg(feature = "framingDuplex")]
#![allow(non_snake_case, non_camel_case_types)]
use std::{io, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use unifinet::protocols::framing::{
    Bytes, SinkExt, StreamExt, createDuplexFraming, newFramedStream,
};
fn run(task: impl std::future::Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(3), task)
                .await
                .expect("Duplex fixture deadline expired");
        });
}
async fn exchange<
    clientStream: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    serverStream: AsyncRead + AsyncWrite + Unpin + Send + 'static,
>(
    client: clientStream,
    server: serverStream,
) {
    let (mut clientWrite, mut clientRead) = createDuplexFraming(client, 2048).unwrap().split();
    let (mut serverWrite, mut serverRead) = createDuplexFraming(server, 2048).unwrap().split();
    let first = tokio::spawn(async move {
        clientWrite.send(Bytes::from(vec![1; 1024])).await.unwrap();
    });
    let second = tokio::spawn(async move {
        serverWrite.send(Bytes::from(vec![2; 1024])).await.unwrap();
    });
    assert!(clientRead.next().await.unwrap().unwrap().as_ref() == [2; 1024]);
    assert!(serverRead.next().await.unwrap().unwrap().as_ref() == [1; 1024]);
    first.await.unwrap();
    second.await.unwrap();
}
#[test]
fn independentDirectionsSurviveSimultaneousBackpressure() {
    run(async {
        let (client, server) = tokio::io::duplex(8);
        exchange(client, server).await;
    });
}
#[test]
fn wireFormatMatchesSequentialFramesAndLimits() {
    run(async {
        let (client, server) = tokio::io::duplex(64);
        let mut client = createDuplexFraming(client, 16).unwrap();
        let mut server = newFramedStream(server, 16).unwrap();
        client.send(Bytes::from_static(&[7, 8])).await.unwrap();
        assert_eq!(
            server.readFrame(Duration::from_secs(1)).await.unwrap(),
            [7, 8]
        );
        server
            .writeFrame(&[], Duration::from_secs(1))
            .await
            .unwrap();
        assert!(client.next().await.unwrap().unwrap().is_empty());
        assert_eq!(
            client
                .send(Bytes::from(vec![0; 17]))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    });
}
#[test]
fn cancelledReadRetainsPartialFrame() {
    run(async {
        let (client, mut peer) = tokio::io::duplex(64);
        let mut client = createDuplexFraming(client, 16).unwrap();
        peer.write_all(&[0, 0, 0, 4, 1, 2]).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(20), client.next())
                .await
                .is_err()
        );
        peer.write_all(&[3, 4]).await.unwrap();
        assert_eq!(
            client.next().await.unwrap().unwrap().as_ref(),
            &[1, 2, 3, 4]
        );
    });
}
#[test]
fn cancelledSendCanStillBeFlushedWithoutResending() {
    run(async {
        let (client, mut peer) = tokio::io::duplex(4);
        let mut client = createDuplexFraming(client, 8).unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(20),
                client.send(Bytes::from_static(&[7; 8]))
            )
            .await
            .is_err()
        );
        assert!(!client.write_buffer().is_empty());
        let receiver = tokio::spawn(async move {
            let mut header = [0; 4];
            peer.read_exact(&mut header).await.unwrap();
            assert_eq!(u32::from_be_bytes(header), 8);
            let mut body = [0; 8];
            peer.read_exact(&mut body).await.unwrap();
            assert_eq!(body, [7; 8]);
        });
        SinkExt::<Bytes>::flush(&mut client).await.unwrap();
        receiver.await.unwrap();
    });
}
#[test]
fn oversizedHeaderIsRejectedBeforeBody() {
    run(async {
        for limit in [0, 1048577] {
            let (client, _) = tokio::io::duplex(8);
            assert!(createDuplexFraming(client, limit).is_err());
        }
        let (client, mut peer) = tokio::io::duplex(8);
        let mut client = createDuplexFraming(client, 16).unwrap();
        peer.write_all(&17u32.to_be_bytes()).await.unwrap();
        assert_eq!(
            client.next().await.unwrap().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        drop(client);
        let mut byte = [0];
        assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
    });
}
#[test]
fn nativeTcpDuplex() {
    run(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        exchange(client, server).await;
    });
}
#[cfg(unix)]
#[test]
fn nativeUnixDuplex() {
    run(async {
        let (client, server) = tokio::net::UnixStream::pair().unwrap();
        exchange(client, server).await;
    });
}

#[cfg(windows)]
#[test]
fn nativeNamedPipeDuplex() {
    use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};
    run(async {
        let name = format!(
            r"\\.\pipe\unifinetDuplex{}{}",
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
        let client = ClientOptions::new().open(&name).unwrap();
        server.connect().await.unwrap();
        exchange(client, server).await;
    });
}
