#![cfg(feature = "processSockets")]
#![allow(non_snake_case)]
use std::{
    io,
    net::{TcpListener, UdpSocket},
    time::Duration,
};
use unifinet::system::{
    processes::openProcess,
    sockets::{
        addressFamily, listProcessSockets, processScanStop, scanProcessSockets, socketProtocol,
    },
};
#[allow(non_upper_case_globals)]
static socketsLock: std::sync::Mutex<()> = std::sync::Mutex::new(());
#[test]
fn nativeProcessSocketEndpointsAndBounds() {
    let guard = socketsLock.lock().unwrap();
    std::hint::black_box(&guard);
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

#[test]
fn boundedProcessScanPreservesEndpointsErrorsAndInputOrder() {
    let guard = socketsLock.lock().unwrap();
    std::hint::black_box(&guard);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap();
    let process = openProcess(std::process::id()).unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "socketScanWaitingChild"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let opened = openProcess(child.id());
    let killed = child.kill();
    let waited = child.wait();
    killed.unwrap();
    waited.unwrap();
    let exited = opened.unwrap();
    let report = scanProcessSockets(
        &[&exited, &process],
        addressFamily::ipv4,
        socketProtocol::tcp,
        Duration::from_secs(3),
        16384,
    )
    .unwrap();
    assert_eq!(report.stopReason, processScanStop::allAttempted);
    assert_eq!(report.remainingProcesses, 0);
    assert_eq!(report.attempts.len(), 2);
    assert_eq!(&report.attempts[0].identity, exited.identity());
    assert_eq!(
        report.attempts[0].result.as_ref().unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    let snapshot = report.attempts[1].result.as_ref().unwrap();
    assert_eq!(&snapshot.identity, process.identity());
    assert!(
        snapshot
            .snapshot
            .records
            .iter()
            .any(|record| record.localEndpoint.address == endpoint.ip()
                && record.localEndpoint.port == endpoint.port())
    );
    let debug = format!("{report:?}");
    assert!(!debug.contains(&endpoint.to_string()));
    let bounded = scanProcessSockets(
        &[&process, &process],
        addressFamily::ipv4,
        socketProtocol::tcp,
        Duration::from_secs(3),
        1,
    )
    .unwrap();
    assert_eq!(bounded.stopReason, processScanStop::recordLimit);
    assert_eq!(bounded.remainingProcesses, 1);
    assert_eq!(bounded.attempts.len(), 1);
    assert_eq!(
        bounded.attempts[0]
            .result
            .as_ref()
            .unwrap()
            .snapshot
            .records
            .len(),
        1
    );
    for (inputs, timeout, limit) in [
        (Vec::new(), Duration::from_secs(1), 1),
        (vec![&process; 257], Duration::from_secs(1), 1),
        (vec![&process], Duration::ZERO, 1),
        (vec![&process], Duration::from_secs(1), 0),
        (vec![&process], Duration::from_secs(1), 16385),
        (vec![&process], Duration::MAX, 1),
    ] {
        assert_eq!(
            scanProcessSockets(
                &inputs,
                addressFamily::ipv4,
                socketProtocol::tcp,
                timeout,
                limit
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
#[test]
#[ignore = "Controlled child used only by the parent socket scan test"]
fn socketScanWaitingChild() {
    std::thread::sleep(Duration::from_secs(15));
}
