#![cfg(feature = "tcpConnections")]
#![allow(non_snake_case)]
use std::{io, time::Duration};
use unifinet::system::{addressFamily, tcp::listTcpConnections};
#[test]
fn queryBoundsBeforeNativeAcquisition() {
    for (timeout, limit) in [
        (Duration::ZERO, 1),
        (Duration::MAX, 1),
        (Duration::from_secs(1), 0),
        (Duration::from_secs(1), 16385),
    ] {
        assert_eq!(
            listTcpConnections(addressFamily::ipv4, timeout, limit)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
#[cfg(not(target_os = "linux"))]
#[test]
fn unsupportedGlobalMeasurementsStayExplicit() {
    assert_eq!(
        listTcpConnections(addressFamily::ipv4, Duration::from_secs(1), 1)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}
#[cfg(target_os = "linux")]
#[test]
fn nativeRowsCarryStableSocketCountersAcrossControlledTransfer() {
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
    };
    for (family, address) in [
        (addressFamily::ipv4, "127.0.0.1:0"),
        (addressFamily::ipv6, "[::1]:0"),
    ] {
        let listener = TcpListener::bind(address).unwrap();
        let mut sender = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut receiver, _) = listener.accept().unwrap();
        sender
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let endpoint = sender.local_addr().unwrap();
        let receiverPort = receiver.local_addr().unwrap().port();
        let select = |snapshot: unifinet::system::tcp::tcpConnectionSnapshot| {
            snapshot
                .records
                .into_iter()
                .find(|row| {
                    row.socket.localEndpoint.address == endpoint.ip()
                        && row.socket.localEndpoint.port == endpoint.port()
                        && row
                            .socket
                            .remoteEndpoint
                            .as_ref()
                            .is_some_and(|remote| remote.port == receiverPort)
                })
                .expect("Controlled sender missing from native TCP dump")
        };
        let before = select(listTcpConnections(family, Duration::from_secs(2), 16384).unwrap());
        sender.write_all(&[7; 4096]).unwrap();
        let mut bytes = [0; 4096];
        receiver.read_exact(&mut bytes).unwrap();
        let after = select(listTcpConnections(family, Duration::from_secs(2), 16384).unwrap());
        assert!(before.socket.nativeCookie.is_some());
        assert_eq!(before.socket.nativeCookie, after.socket.nativeCookie);
        let before = before.info.unwrap();
        let after = after.info.unwrap();
        assert_eq!(before.basis, after.basis);
        assert!(after.sentBytes.unwrap().value >= before.sentBytes.unwrap().value + 4096);
        let bounded = listTcpConnections(family, Duration::from_secs(2), 1).unwrap();
        assert_eq!(bounded.records.len(), 1);
        assert!(bounded.truncated);
    }
}
