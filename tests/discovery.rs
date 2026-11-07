#![allow(non_snake_case)]
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener},
    time::{Duration, Instant},
};
use unifinet::diagnostics::discovery::discoverTcpRange;

#[test]
fn explicitLoopbackHandshakeAndRefusal() {
    checkLoopback(IpAddr::V4(Ipv4Addr::LOCALHOST));
    checkLoopback(IpAddr::V6(Ipv6Addr::LOCALHOST));
}

fn checkLoopback(address: IpAddr) {
    let listener = TcpListener::bind((address, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let report = discoverTcpRange(
        address,
        address,
        &[port, port],
        Duration::from_secs(1),
        Instant::now() + Duration::from_secs(2),
    )
    .unwrap();
    assert_eq!(report.plannedTargets, 2);
    assert_eq!(report.reports.len(), 2);
    assert!(!report.deadlineReached);
    for attempt in report.reports {
        assert!(attempt.connection.is_ok());
        assert_eq!(attempt.target.port(), port);
    }
    drop(listener);
    let report = discoverTcpRange(
        address,
        address,
        &[port],
        Duration::from_secs(1),
        Instant::now() + Duration::from_secs(2),
    )
    .unwrap();
    assert_eq!(report.reports.len(), 1);
    assert!(report.reports[0].connection.is_err());
}

#[test]
fn exhaustedDeadlineHasExplicitUnattemptedWork() {
    for address in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        let report = discoverTcpRange(
            address,
            address,
            &[80, 443],
            Duration::from_secs(1),
            Instant::now(),
        )
        .unwrap();
        assert_eq!(report.plannedTargets, 2);
        assert!(report.reports.is_empty());
        assert!(report.deadlineReached);
    }
    let report = discoverTcpRange(
        "127.0.0.1".parse().unwrap(),
        "127.0.1.0".parse().unwrap(),
        &[80],
        Duration::from_secs(1),
        Instant::now(),
    )
    .unwrap();
    assert_eq!(report.plannedTargets, 256);
    let report = discoverTcpRange(
        "::1".parse().unwrap(),
        "::100".parse().unwrap(),
        &[80],
        Duration::from_secs(1),
        Instant::now(),
    )
    .unwrap();
    assert_eq!(report.plannedTargets, 256);
}

#[test]
fn rejectsEntireInvalidRequestBeforeAnyAttempt() {
    let address: IpAddr = "127.0.0.1".parse().unwrap();
    let validate = |first, last, ports: &[u16], timeout| {
        assert_eq!(
            discoverTcpRange(first, last, ports, timeout, Instant::now())
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    };
    let second = Duration::from_secs(1);
    validate(address, address, &[], second);
    validate(address, address, &[0], second);
    validate(address, address, &[80; 65], second);
    validate(address, address, &[80], Duration::ZERO);
    validate(address, address, &[80], Duration::MAX);
    validate(address, "::1".parse().unwrap(), &[80], second);
    validate(address, "127.0.0.0".parse().unwrap(), &[80], second);
    validate(address, "127.0.1.1".parse().unwrap(), &[80], second);
    validate(address, "127.0.0.5".parse().unwrap(), &[80; 64], second);
    for invalid in [
        "0.0.0.0",
        "255.255.255.255",
        "224.0.0.1",
        "::",
        "ff02::1",
        "fe80::1",
        "::ffff:127.0.0.1",
    ] {
        let invalid = invalid.parse().unwrap();
        validate(invalid, invalid, &[80], second);
    }
    validate(
        "::".parse().unwrap(),
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap(),
        &[80],
        second,
    );
    validate(
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap(),
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap(),
        &[80],
        second,
    );
}

#[test]
fn inclusiveRangePreservesAddressThenPortOrder() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let first: IpAddr = "127.0.0.1".parse().unwrap();
    let last: IpAddr = "127.0.0.2".parse().unwrap();
    let report = discoverTcpRange(
        first,
        last,
        &[port, port],
        Duration::from_secs(1),
        Instant::now() + Duration::from_secs(3),
    )
    .unwrap();
    assert_eq!(report.plannedTargets, 4);
    assert_eq!(report.reports.len(), 4);
    assert!(!report.deadlineReached);
    assert_eq!(
        report
            .reports
            .iter()
            .map(|attempt| attempt.target.ip())
            .collect::<Vec<_>>(),
        vec![first, first, last, last]
    );
    // Only 127.0.0.1 owns a listener; do not rely on an OS-specific loopback alias.
    assert!(
        report.reports[..2]
            .iter()
            .all(|attempt| attempt.connection.is_ok())
    );
    assert!(
        report
            .reports
            .iter()
            .all(|attempt| attempt.target.port() == port)
    );
    for attempt in &report.reports[2..] {
        let error = attempt.connection.as_ref().unwrap_err();
        // Later attempts may receive only the remaining shared deadline budget.
        assert!(error.kind() == io::ErrorKind::TimedOut || error.raw_os_error().is_some());
    }
}

#[cfg(feature = "diagnosticsAsync")]
#[test]
fn asyncRangePreservesValidationOrderingAndDeadlineEvidence() {
    use unifinet::diagnostics::discovery::discoverTcpRangeAsync;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            for address in [
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ] {
                let listener = tokio::net::TcpListener::bind((address, 0)).await.unwrap();
                let port = listener.local_addr().unwrap().port();
                let expired = discoverTcpRangeAsync(
                    address,
                    address,
                    &[port, port],
                    Duration::from_secs(1),
                    Instant::now(),
                )
                .await
                .unwrap();
                assert!(expired.reports.is_empty());
                assert_eq!(expired.plannedTargets, 2);
                assert!(expired.deadlineReached);
                assert_eq!(
                    discoverTcpRangeAsync(
                        address,
                        address,
                        &[port, 0],
                        Duration::from_secs(1),
                        Instant::now()
                    )
                    .await
                    .unwrap_err()
                    .kind(),
                    io::ErrorKind::InvalidInput
                );
                assert!(
                    tokio::time::timeout(Duration::from_millis(20), listener.accept())
                        .await
                        .is_err()
                );
                let report = discoverTcpRangeAsync(
                    address,
                    address,
                    &[port, port],
                    Duration::from_secs(1),
                    Instant::now() + Duration::from_secs(5),
                )
                .await
                .unwrap();
                assert_eq!(report.reports.len(), 2);
                assert!(!report.deadlineReached);
                for attempt in report.reports {
                    let (_, peer) = listener.accept().await.unwrap();
                    assert_eq!(attempt.target.ip(), address);
                    assert_eq!(attempt.target.port(), port);
                    assert_eq!(attempt.connection.unwrap(), peer);
                }
            }
        });
}
