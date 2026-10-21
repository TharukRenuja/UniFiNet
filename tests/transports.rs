#![cfg(feature = "transportAsync")]
#![allow(non_snake_case)]
use std::{io, net::SocketAddr, time::Duration};
use unifinet::protocols::asynchronous::{
    acceptTcp, bindUdp, connectTcp,
    nativeIo::{AsyncReadExt, AsyncWriteExt},
    net,
};
fn run(future: impl std::future::Future<Output = ()>) {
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
#[test]
fn nativeTcpAndUdpExchangeBothFamilies() {
    run(async {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let local: SocketAddr = address.parse().unwrap();
            let listener = net::TcpListener::bind(local).await.unwrap();
            let mut client = connectTcp(listener.local_addr().unwrap(), Duration::from_secs(1))
                .await
                .unwrap();
            let (mut server, _) = listener.accept().await.unwrap();
            client.write_all(b"ping").await.unwrap();
            let mut buffer = [0; 4];
            server.read_exact(&mut buffer).await.unwrap();
            assert_eq!(&buffer, b"ping");
            server.write_all(b"pong").await.unwrap();
            client.read_exact(&mut buffer).await.unwrap();
            assert_eq!(&buffer, b"pong");
            drop(client);
            assert_eq!(server.read(&mut buffer).await.unwrap(), 0);
            let first = bindUdp(local, Duration::from_secs(1)).await.unwrap();
            let second = bindUdp(local, Duration::from_secs(1)).await.unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(20), second.recv_from(&mut buffer))
                    .await
                    .is_err()
            );
            first
                .send_to(b"ping", second.local_addr().unwrap())
                .await
                .unwrap();
            let (count, peer) = second.recv_from(&mut buffer).await.unwrap();
            assert_eq!(count, 4);
            assert_eq!(peer, first.local_addr().unwrap());
            assert_eq!(&buffer, b"ping");
            let address = first.local_addr().unwrap();
            drop(first);
            drop(bindUdp(address, Duration::from_secs(1)).await.unwrap());
        }
    });
}
#[test]
fn invalidUnpolledAndNativeErrorsStayExplicit() {
    run(async {
        let listener = net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        for timeout in [Duration::ZERO, Duration::MAX] {
            assert_eq!(
                connectTcp(address, timeout).await.unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(
                bindUdp(address, timeout).await.unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        drop(connectTcp(address, Duration::from_secs(1)));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err()
        );
        let occupied = bindUdp(address, Duration::from_secs(1)).await.unwrap();
        let error = bindUdp(address, Duration::from_secs(1)).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        assert!(error.raw_os_error().is_some());
        drop(occupied);
        drop(listener);
        let error = connectTcp(address, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        assert!(error.raw_os_error().is_some());
    });
}
#[cfg(target_os = "linux")]
#[test]
fn cancellingAndLateTcpAttemptsReleaseOwnedSocket() {
    use std::{
        future::Future,
        task::{Context, Waker},
    };
    for cancel in [true, false] {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut attempt = Box::pin(connectTcp(
            listener.local_addr().unwrap(),
            Duration::from_millis(20),
        ));
        {
            let _entered = runtime.enter();
            assert!(
                attempt
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        }
        if cancel {
            drop(attempt);
        } else {
            std::thread::sleep(Duration::from_millis(50));
            assert_eq!(
                runtime.block_on(attempt).unwrap_err().kind(),
                io::ErrorKind::TimedOut
            );
        }
        listener.set_nonblocking(true).unwrap();
        runtime.block_on(async {
            let listener = net::TcpListener::from_std(listener).unwrap();
            let mut peer = tokio::time::timeout(Duration::from_secs(1), listener.accept())
                .await
                .unwrap()
                .unwrap()
                .0;
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), peer.read(&mut [0; 1]))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
        });
    }
}

#[test]
fn acceptTimeoutAndInvalidBoundsPreserveListenerAndQueuedClients() {
    run(async {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let listener = net::TcpListener::bind(address).await.unwrap();
            assert_eq!(
                acceptTcp(&listener, Duration::from_millis(20))
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::TimedOut
            );
            let mut client = connectTcp(listener.local_addr().unwrap(), Duration::from_secs(1))
                .await
                .unwrap();
            for timeout in [Duration::ZERO, Duration::MAX] {
                assert_eq!(
                    acceptTcp(&listener, timeout).await.unwrap_err().kind(),
                    io::ErrorKind::InvalidInput
                );
            }
            drop(acceptTcp(&listener, Duration::from_secs(1)));
            let (mut server, peer) = acceptTcp(&listener, Duration::from_secs(1)).await.unwrap();
            assert_eq!(peer, client.local_addr().unwrap());
            client.write_all(b"ping").await.unwrap();
            let mut buffer = [0; 4];
            server.read_exact(&mut buffer).await.unwrap();
            assert_eq!(&buffer, b"ping");
            drop(server);
            assert_eq!(client.read(&mut buffer).await.unwrap(), 0);
        }
    });
}
#[test]
fn cancellingPolledAcceptKeepsListenerUsable() {
    use std::{
        future::Future,
        task::{Context, Waker},
    };
    run(async {
        let listener = net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut attempt = Box::pin(acceptTcp(&listener, Duration::from_secs(1)));
        assert!(
            attempt
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        drop(attempt);
        let client = connectTcp(listener.local_addr().unwrap(), Duration::from_secs(1))
            .await
            .unwrap();
        let (server, peer) = acceptTcp(&listener, Duration::from_secs(1)).await.unwrap();
        assert_eq!(peer, client.local_addr().unwrap());
        drop(server);
        drop(client);
        assert_eq!(
            acceptTcp(&listener, Duration::from_millis(20))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
    });
}
