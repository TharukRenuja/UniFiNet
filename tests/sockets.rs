#![cfg(feature = "socketInfo")]
#![allow(non_snake_case)]
use std::{io, time::Duration};
use unifinet::system::sockets::{addressFamily, listSockets, socketProtocol};
#[test]
fn invalidLimitsFailBeforeNativeQuery() {
    for (timeout, limit) in [
        (Duration::ZERO, 1),
        (Duration::from_secs(1), 0),
        (Duration::from_secs(1), 16385),
        (Duration::MAX, 1),
    ] {
        assert_eq!(
            listSockets(addressFamily::ipv4, socketProtocol::tcp, timeout, limit)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
#[cfg(target_os = "linux")]
mod native {
    use super::*;
    use std::{
        net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket},
        os::fd::AsRawFd,
        thread,
        time::Instant,
    };
    use unifinet::{
        protocols::tcp::connectTcp,
        system::sockets::{socketEndpoint, tcpState},
    };
    fn cookie(socket: &impl AsRawFd) -> io::Result<u64> {
        let mut value = 0u64;
        let mut length = std::mem::size_of::<u64>() as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_COOKIE,
                (&mut value as *mut u64).cast(),
                &mut length,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        assert_eq!(length as usize, std::mem::size_of::<u64>());
        assert_ne!(value, 0);
        Ok(value)
    }
    fn matches(endpoint: &socketEndpoint, address: SocketAddr) -> bool {
        endpoint.address == address.ip() && endpoint.port == address.port()
    }
    fn accept(listener: &TcpListener) -> io::Result<TcpStream> {
        listener.set_nonblocking(true)?;
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match listener.accept() {
                Ok((stream, _)) => return Ok(stream),
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(5))
                }
                Err(error) => return Err(error),
            }
        }
    }
    fn exercise(address: IpAddr, family: addressFamily) -> io::Result<()> {
        let timeout = Duration::from_secs(3);
        let listener = TcpListener::bind(SocketAddr::new(address, 0))?;
        let client = connectTcp(listener.local_addr()?, timeout)?;
        let server = accept(&listener)?;
        let listenerCookie = cookie(&listener)?;
        let clientCookie = cookie(&client)?;
        let serverCookie = cookie(&server)?;
        assert_ne!(clientCookie, serverCookie);
        let tcp = listSockets(family, socketProtocol::tcp, timeout, 16384)?;
        assert!(!tcp.truncated);
        let listenerRow = tcp
            .records
            .iter()
            .find(|record| record.nativeCookie == Some(listenerCookie))
            .expect("Native listener missing");
        assert_eq!(listenerRow.tcpState, Some(tcpState::listening));
        assert_eq!(listenerRow.remoteEndpoint, None);
        for stream in [&client, &server] {
            let value = cookie(stream)?;
            let row = tcp
                .records
                .iter()
                .find(|record| record.nativeCookie == Some(value))
                .expect("Native established TCP socket missing");
            assert_eq!(row.tcpState, Some(tcpState::established));
            assert!(matches(&row.localEndpoint, stream.local_addr()?));
            assert!(matches(
                row.remoteEndpoint.as_ref().unwrap(),
                stream.peer_addr()?
            ));
            assert!(row.nativeInode.is_some());
            assert_eq!(row.nativeUid, Some(unsafe { libc::geteuid() }));
        }
        let limited = listSockets(family, socketProtocol::tcp, timeout, 1)?;
        assert_eq!(limited.records.len(), 1);
        assert!(limited.truncated);
        let peer = UdpSocket::bind(SocketAddr::new(address, 0))?;
        let client = UdpSocket::bind(SocketAddr::new(address, 0))?;
        client.connect(peer.local_addr()?)?;
        let clientCookie = cookie(&client)?;
        let peerCookie = cookie(&peer)?;
        let udp = listSockets(family, socketProtocol::udp, timeout, 16384)?;
        assert!(!udp.truncated);
        let row = udp
            .records
            .iter()
            .find(|record| record.nativeCookie == Some(clientCookie))
            .expect("Native UDP socket missing");
        assert!(matches(&row.localEndpoint, client.local_addr()?));
        assert!(matches(
            row.remoteEndpoint.as_ref().unwrap(),
            peer.local_addr()?
        ));
        assert_eq!(row.tcpState, None);
        let unconnected = udp
            .records
            .iter()
            .find(|record| record.nativeCookie == Some(peerCookie))
            .unwrap();
        assert_eq!(unconnected.remoteEndpoint, None);
        Ok(())
    }
    #[test]
    fn ipv4SocketStateAndCookies() {
        exercise("127.0.0.1".parse().unwrap(), addressFamily::ipv4).unwrap();
        eprintln!("Native IPv4 TCP/UDP socket fixture exercised");
    }
    #[test]
    fn ipv6SocketStateAndCookies() {
        match exercise("::1".parse().unwrap(), addressFamily::ipv6) {
            Ok(()) => eprintln!("Native IPv6 TCP/UDP socket fixture exercised"),
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT | libc::EADDRNOTAVAIL)
                ) =>
            {
                eprintln!("Native IPv6 socket fixture unavailable: {error}")
            }
            Err(error) => panic!("Native IPv6 socket fixture: {error}"),
        }
    }
}
