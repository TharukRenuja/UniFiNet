#![cfg(feature = "processSockets")]
#![allow(non_snake_case)]
use std::{
    io,
    net::{TcpListener, UdpSocket},
    time::Duration,
};
use unifinet::system::{
    processes::openProcess,
    sockets::{addressFamily, listProcessSockets, socketProtocol},
};
#[test]
fn nativeProcessSocketEndpointsAndBounds() {
    let process = openProcess(std::process::id()).unwrap();
    assert_eq!(
        listProcessSockets(
            &process,
            addressFamily::ipv4,
            socketProtocol::tcp,
            Duration::ZERO,
            1
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        listProcessSockets(
            &process,
            addressFamily::ipv4,
            socketProtocol::tcp,
            Duration::from_secs(3),
            0
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::InvalidInput
    );
    for (family, address) in [
        (addressFamily::ipv4, "127.0.0.1:0"),
        (addressFamily::ipv6, "[::1]:0"),
    ] {
        let listener = TcpListener::bind(address).unwrap();
        let second = TcpListener::bind(address).unwrap();
        let datagram = UdpSocket::bind(address).unwrap();
        for (protocol, endpoint) in [
            (socketProtocol::tcp, listener.local_addr().unwrap()),
            (socketProtocol::udp, datagram.local_addr().unwrap()),
        ] {
            let result =
                listProcessSockets(&process, family, protocol, Duration::from_secs(3), 16384)
                    .unwrap();
            assert_eq!(&result.identity, process.identity());
            assert!(!result.snapshot.truncated);
            let row = result
                .snapshot
                .records
                .iter()
                .find(|row| {
                    row.localEndpoint.address == endpoint.ip()
                        && row.localEndpoint.port == endpoint.port()
                })
                .expect("Controlled process endpoint missing");
            assert!(
                row.processAssociations
                    .as_ref()
                    .unwrap()
                    .iter()
                    .any(|owner| owner.processId == std::process::id())
            );
        }
        let bounded = listProcessSockets(
            &process,
            family,
            socketProtocol::tcp,
            Duration::from_secs(3),
            1,
        )
        .unwrap();
        assert_eq!(bounded.snapshot.records.len(), 1);
        assert!(bounded.snapshot.truncated);
        drop((listener, second, datagram));
    }
}
