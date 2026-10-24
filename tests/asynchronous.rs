#![cfg(feature = "transportAsync")]
#![allow(non_snake_case)]
use std::{io, time::Duration};
use unifinet::protocols::asynchronous::{acceptTcp, bindTcp, bindUdp, connectTcp, connectUdp};
#[test]
fn cancelledAndExpiredAcceptPreserveListener() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let address = "127.0.0.1:0".parse().unwrap();
            assert_eq!(
                bindTcp(address, Duration::ZERO).await.unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(
                bindTcp(address, Duration::MAX).await.unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            let listener = bindTcp(address, Duration::from_secs(1)).await.unwrap();
            assert_eq!(
                bindTcp(listener.local_addr().unwrap(), Duration::from_secs(1))
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::AddrInUse
            );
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

#[test]
fn udpTimeoutPreservesEmptyDatagramsAndPeerAddresses() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(3), async {
                let address = "127.0.0.1:0".parse().unwrap();
                assert!(bindUdp(address, Duration::ZERO).await.is_err());
                let first = bindUdp(address, Duration::from_secs(1)).await.unwrap();
                let second = bindUdp(address, Duration::from_secs(1)).await.unwrap();
                let mut buffer = [0; 8];
                assert!(
                    tokio::time::timeout(Duration::from_millis(10), second.recv_from(&mut buffer))
                        .await
                        .is_err()
                );
                for payload in [&b""[..], &b"message"[..]] {
                    assert_eq!(
                        first
                            .send_to(payload, second.local_addr().unwrap())
                            .await
                            .unwrap(),
                        payload.len()
                    );
                    let (length, peer) = second.recv_from(&mut buffer).await.unwrap();
                    assert_eq!(peer, first.local_addr().unwrap());
                    assert_eq!(&buffer[..length], payload);
                }
            })
            .await
            .unwrap();
        });
}

#[test]
fn connectedUdpSelectsPeerWithoutSendingAndPreservesEmptyDatagrams() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(3), async {
                for address in ["127.0.0.1:0", "[::1]:0"] {
                    let localAddress = address.parse().unwrap();
                    let peer = bindUdp(localAddress, Duration::from_secs(1)).await.unwrap();
                    let peerAddress = peer.local_addr().unwrap();
                    for timeout in [Duration::ZERO, Duration::MAX] {
                        assert_eq!(
                            connectUdp(localAddress, peerAddress, timeout)
                                .await
                                .unwrap_err()
                                .kind(),
                            io::ErrorKind::InvalidInput
                        );
                    }
                    assert_eq!(
                        connectUdp(peerAddress, peerAddress, Duration::from_secs(1))
                            .await
                            .unwrap_err()
                            .kind(),
                        io::ErrorKind::AddrInUse
                    );
                    let client = connectUdp(localAddress, peerAddress, Duration::from_secs(1))
                        .await
                        .unwrap();
                    assert_eq!(client.peer_addr().unwrap(), peerAddress);
                    let mut buffer = [0; 8];
                    assert!(
                        tokio::time::timeout(
                            Duration::from_millis(10),
                            peer.recv_from(&mut buffer)
                        )
                        .await
                        .is_err()
                    );
                    for payload in [&b""[..], &b"message"[..]] {
                        assert_eq!(client.send(payload).await.unwrap(), payload.len());
                        let (length, sender) = peer.recv_from(&mut buffer).await.unwrap();
                        assert_eq!(sender, client.local_addr().unwrap());
                        assert_eq!(&buffer[..length], payload);
                        peer.send_to(payload, sender).await.unwrap();
                        let length = client.recv(&mut buffer).await.unwrap();
                        assert_eq!(&buffer[..length], payload);
                    }
                }
            })
            .await
            .unwrap();
        });
}

#[cfg(target_os = "linux")]
#[test]
fn failedUdpPeerSelectionReleasesExplicitLocalPort() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let reserved = bindUdp("127.0.0.1:0".parse().unwrap(), Duration::from_secs(1))
                .await
                .unwrap();
            let localAddress = reserved.local_addr().unwrap();
            drop(reserved);
            // Linux rejects an IPv6 peer on this explicitly IPv4 socket after binding it.
            let error = connectUdp(
                localAddress,
                "[::1]:9".parse().unwrap(),
                Duration::from_secs(1),
            )
            .await
            .unwrap_err();
            let native = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let nativeError = native.connect("[::1]:9").unwrap_err();
            assert!(nativeError.raw_os_error().is_some());
            assert_eq!(error.raw_os_error(), nativeError.raw_os_error());
            let rebound = bindUdp(localAddress, Duration::from_secs(1)).await.unwrap();
            assert_eq!(rebound.local_addr().unwrap(), localAddress);
        });
}
