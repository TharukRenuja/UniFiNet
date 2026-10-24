#![cfg(feature = "transportAsync")]
#![allow(non_snake_case)]
use std::{io, time::Duration};
use unifinet::protocols::asynchronous::{acceptTcp, connectTcp, net};
#[test]
fn cancelledAndExpiredAcceptPreserveListener() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let listener = net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            assert_eq!(
                acceptTcp(&listener, Duration::ZERO)
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(
                acceptTcp(&listener, Duration::from_millis(10))
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::TimedOut
            );
            assert!(
                tokio::time::timeout(
                    Duration::from_millis(10),
                    acceptTcp(&listener, Duration::from_secs(1))
                )
                .await
                .is_err()
            );
            let client = connectTcp(listener.local_addr().unwrap(), Duration::from_secs(1))
                .await
                .unwrap();
            let (server, peer) = acceptTcp(&listener, Duration::from_secs(1)).await.unwrap();
            assert_eq!(peer, client.local_addr().unwrap());
            assert_eq!(server.local_addr().unwrap(), client.peer_addr().unwrap());
            drop((client, server));
            let client = connectTcp(listener.local_addr().unwrap(), Duration::from_secs(1))
                .await
                .unwrap();
            let (server, peer) = acceptTcp(&listener, Duration::from_secs(1)).await.unwrap();
            assert_eq!(peer, client.local_addr().unwrap());
            drop((client, server));
        });
}
