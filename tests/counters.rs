#![cfg(feature = "counterInfo")]
#![allow(non_snake_case)]
use std::{io, time::Duration};
use unifinet::system::counters::listInterfaceCounters;
#[test]
fn invalidCounterQueriesAreRejected() {
    for (timeout, limit) in [
        (Duration::ZERO, 1),
        (Duration::MAX, 1),
        (Duration::from_secs(1), 0),
        (Duration::from_secs(1), 16385),
    ] {
        assert_eq!(
            listInterfaceCounters(timeout, limit).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
#[test]
fn nativeCountersHaveAnExplicitEnvelope() {
    let before = std::time::Instant::now();
    let result = listInterfaceCounters(Duration::from_secs(3), 16384).unwrap();
    assert!(result.queryStarted >= before);
    assert!(result.queryFinished >= result.queryStarted);
    assert!(result.queryFinished <= std::time::Instant::now());
    let mut seen = std::collections::BTreeSet::new();
    for row in result.records {
        assert!(seen.insert(row.interfaceIndex));
        assert_ne!(row.interfaceIndex, 0);
        assert!([None, Some(32), Some(64)].contains(&row.counterBits));
    }
    let limited = listInterfaceCounters(Duration::from_secs(3), 1).unwrap();
    assert!(limited.records.len() <= 1);
}
#[cfg(target_os = "linux")]
#[test]
fn controlledLoopbackBytesAdvanceNativeCounters() {
    use std::net::UdpSocket;
    let index = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
    assert_ne!(index, 0);
    let read = || {
        listInterfaceCounters(Duration::from_secs(3), 16384)
            .unwrap()
            .records
            .into_iter()
            .find(|row| row.interfaceIndex == index)
            .unwrap()
    };
    let before = read();
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let bytes = [42u8; 1024];
    assert_eq!(
        sender
            .send_to(&bytes, receiver.local_addr().unwrap())
            .unwrap(),
        bytes.len()
    );
    let mut received = [0; 2048];
    assert_eq!(receiver.recv_from(&mut received).unwrap().0, bytes.len());
    let after = read();
    assert_eq!(after.measurementBasis, before.measurementBasis);
    assert!(
        after
            .receivedBytes
            .unwrap()
            .checked_sub(before.receivedBytes.unwrap())
            .unwrap()
            >= bytes.len() as u64
    );
    assert!(
        after
            .sentBytes
            .unwrap()
            .checked_sub(before.sentBytes.unwrap())
            .unwrap()
            >= bytes.len() as u64
    );
}
