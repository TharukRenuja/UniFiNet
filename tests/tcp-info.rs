#![cfg(feature = "tcpInfo")]
#![allow(non_snake_case)]
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    time::Duration,
};
use unifinet::system::tcp::getTcpInfo;
#[test]
fn connectedStreamCountersTrackControlledTraffic() {
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let listener = TcpListener::bind(address).unwrap();
        let mut sender = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut receiver, _) = listener.accept().unwrap();
        sender
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        for timeout in [Duration::ZERO, Duration::MAX] {
            assert_eq!(
                getTcpInfo(&sender, timeout).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        let beforeSender = getTcpInfo(&sender, Duration::from_secs(1)).unwrap();
        let beforeReceiver = getTcpInfo(&receiver, Duration::from_secs(1)).unwrap();
        sender.write_all(&[7; 4096]).unwrap();
        let mut received = [0; 4096];
        receiver.read_exact(&mut received).unwrap();
        assert!(received == [7; 4096]);
        let afterSender = getTcpInfo(&sender, Duration::from_secs(1)).unwrap();
        let afterReceiver = getTcpInfo(&receiver, Duration::from_secs(1)).unwrap();
        assert_eq!(beforeSender.basis, afterSender.basis);
        let sent = afterSender.sentBytes.unwrap();
        let received = afterReceiver.receivedBytes.unwrap();
        assert_eq!(sent.bitWidth, 64);
        assert_eq!(received.bitWidth, 64);
        assert!(sent.value >= beforeSender.sentBytes.unwrap().value + 4096);
        assert!(received.value >= beforeReceiver.receivedBytes.unwrap().value + 4096);
        // Reading metadata must leave both directions usable.
        receiver.write_all(&[9]).unwrap();
        sender
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut reply = [0];
        sender.read_exact(&mut reply).unwrap();
        assert_eq!(reply, [9]);
    }
}

#[test]
fn pathMtuRespectsProviderSupport() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (_peer, _) = listener.accept().unwrap();
    let result = unifinet::system::tcp::getSocketPathMtu(&stream, Duration::from_secs(2));
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    assert!(result.unwrap() >= 68);
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Unsupported);
    assert_eq!(
        unifinet::system::tcp::getSocketPathMtu(&stream, Duration::ZERO)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
}

#[cfg(target_os = "macos")]
#[test]
fn darwinIpv6PathMtuUsesNativeProvider() {
    let listener = TcpListener::bind("[::1]:0").unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (_peer, _) = listener.accept().unwrap();
    let mtu = unifinet::system::tcp::getSocketPathMtu(&stream, Duration::from_secs(2)).unwrap();
    assert!((1280..=65535).contains(&mtu));
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
#[test]
fn ipv6PathMtuUsesConnectedRoute() {
    let listener = TcpListener::bind("[::1]:0").unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (peer, _) = listener.accept().unwrap();
    for socket in [&stream, &peer] {
        assert!(
            unifinet::system::tcp::getSocketPathMtu(socket, Duration::from_secs(2)).unwrap()
                >= 1280
        );
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
#[test]
fn connectedDatagramMtuPreservesPeerAndRejectsUnconnectedSockets() {
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        let peer = std::net::UdpSocket::bind(bind).unwrap();
        let socket = std::net::UdpSocket::bind(bind).unwrap();
        assert!(
            unifinet::system::tcp::getDatagramPathMtu(&socket, Duration::from_secs(2)).is_err()
        );
        socket.connect(peer.local_addr().unwrap()).unwrap();
        let before = socket.peer_addr().unwrap();
        let mtu =
            unifinet::system::tcp::getDatagramPathMtu(&socket, Duration::from_secs(2)).unwrap();
        assert!(mtu >= if before.is_ipv4() { 68 } else { 1280 });
        assert_eq!(socket.peer_addr().unwrap(), before);
    }
}
