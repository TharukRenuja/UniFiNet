#![cfg(feature = "socketInfo")]
#![allow(non_snake_case)]
use std::{io, time::Duration};
use unifinet::system::sockets::getProcessSocket;
#[test]
fn invalidDetailsFailBeforeNativeQuery() {
    for (pid, descriptor, timeout) in [
        (0, 0, Duration::from_secs(1)),
        (u32::MAX, 0, Duration::from_secs(1)),
        (1, u32::MAX, Duration::from_secs(1)),
        (1, 0, Duration::ZERO),
        (1, 0, Duration::MAX),
    ] {
        assert_eq!(
            getProcessSocket(pid, descriptor, timeout)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[test]
fn unavailableDetailsRemainExplicit() {
    assert_eq!(
        getProcessSocket(std::process::id(), 0, Duration::from_secs(1))
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod native {
    use super::*;
    use std::{
        net::{IpAddr, TcpListener, TcpStream, UdpSocket},
        os::fd::AsRawFd,
    };
    use unifinet::system::sockets::{addressFamily, associationBasis, socketProtocol, tcpState};
    #[test]
    fn selfSocketsRetainEndpointsStateAndDuplicates() {
        for host in ["127.0.0.1", "::1"] {
            let ip: IpAddr = host.parse().unwrap();
            let inspect = |descriptor: i32| {
                getProcessSocket(
                    std::process::id(),
                    descriptor as u32,
                    Duration::from_secs(2),
                )
                .unwrap()
            };
            let listener = TcpListener::bind((ip, 0)).unwrap();
            let listening = inspect(listener.as_raw_fd());
            assert_eq!(listening.protocol, socketProtocol::tcp);
            assert_eq!(
                listening.family,
                if ip.is_ipv4() {
                    addressFamily::ipv4
                } else {
                    addressFamily::ipv6
                }
            );
            assert_eq!(listening.record.localEndpoint.address, ip);
            assert_eq!(
                listening.record.localEndpoint.port,
                listener.local_addr().unwrap().port()
            );
            assert!(listening.record.remoteEndpoint.is_none());
            assert_eq!(listening.record.tcpState, Some(tcpState::listening));
            let client =
                TcpStream::connect_timeout(&listener.local_addr().unwrap(), Duration::from_secs(2))
                    .unwrap();
            let (server, _) = listener.accept().unwrap();
            let duplicate = client.try_clone().unwrap();
            for socket in [&client, &duplicate, &server] {
                let result = inspect(socket.as_raw_fd());
                assert_eq!(result.record.tcpState, Some(tcpState::established));
                assert_eq!(
                    result.record.localEndpoint.address,
                    socket.local_addr().unwrap().ip()
                );
                assert_eq!(
                    result.record.localEndpoint.port,
                    socket.local_addr().unwrap().port()
                );
                let peer = result.record.remoteEndpoint.unwrap();
                assert_eq!(peer.address, socket.peer_addr().unwrap().ip());
                assert_eq!(peer.port, socket.peer_addr().unwrap().port());
                assert_eq!(result.record.processAssociations.unwrap()[0].basis, {
                    #[cfg(target_os = "macos")]
                    {
                        associationBasis::nativeProcessDescriptor
                    }
                    #[cfg(target_os = "linux")]
                    {
                        associationBasis::nativeDescriptorInodeMatch
                    }
                });
            }
            let receiver = UdpSocket::bind((ip, 0)).unwrap();
            let sender = UdpSocket::bind((ip, 0)).unwrap();
            let unconnected = inspect(sender.as_raw_fd());
            assert_eq!(unconnected.protocol, socketProtocol::udp);
            assert!(unconnected.record.remoteEndpoint.is_none());
            assert!(unconnected.record.tcpState.is_none());
            sender.connect(receiver.local_addr().unwrap()).unwrap();
            let connected = inspect(sender.as_raw_fd());
            let peer = connected.record.remoteEndpoint.unwrap();
            assert_eq!(peer.address, ip);
            assert_eq!(peer.port, receiver.local_addr().unwrap().port());
        }
    }
    #[test]
    fn unsupportedKindsAndClosedDescriptorsAreExplicit() {
        let (socket, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let descriptor = socket.as_raw_fd() as u32;
        assert_eq!(
            getProcessSocket(std::process::id(), descriptor, Duration::from_secs(2))
                .unwrap_err()
                .kind(),
            {
                #[cfg(target_os = "macos")]
                {
                    io::ErrorKind::Unsupported
                }
                #[cfg(target_os = "linux")]
                {
                    io::ErrorKind::NotFound
                }
            }
        );
        drop(socket);
        assert!(getProcessSocket(std::process::id(), descriptor, Duration::from_secs(2)).is_err());
    }
}
