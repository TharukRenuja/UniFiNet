#![allow(non_snake_case)]
use std::{io, net::TcpListener, time::Duration};
use unifinet::diagnostics::probeTcp;

#[test]
fn handshakeSendsNoApplicationData() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap();
    let result = probeTcp(target, Duration::from_secs(1)).unwrap();
    assert_eq!(result.target, target);
    let local = result.connection.unwrap();
    assert!(local.ip().is_loopback());
    assert_ne!(local.port(), 0);
    let (mut stream, peer) = listener.accept().unwrap();
    assert_eq!(peer, local);
    stream
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let mut bytes = [0; 1];
    assert_eq!(std::io::Read::read(&mut stream, &mut bytes).unwrap(), 0);
}

#[test]
fn refusalPreservesNativeErrorAndTiming() {
    // shortcut: a just-closed local port can be reused; isolate fixtures if CI sees contention.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap();
    drop(listener);
    let started = std::time::Instant::now();
    let result = probeTcp(target, Duration::from_secs(1)).unwrap();
    assert_eq!(result.target, target);
    let error = result.connection.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    assert!(error.raw_os_error().is_some());
    assert!(result.elapsed <= started.elapsed());
}

#[test]
fn invalidTimeoutsAreRejected() {
    let target = "127.0.0.1:1".parse().unwrap();
    for timeout in [Duration::ZERO, Duration::MAX] {
        assert_eq!(
            probeTcp(target, timeout).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
