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

fn snapshots() -> (
    unifinet::system::counters::interfaceCounterSnapshot,
    unifinet::system::counters::interfaceCounterSnapshot,
) {
    use std::time::Instant;
    use unifinet::system::counters::{interfaceCounterSnapshot, interfaceCounters};
    let started = Instant::now();
    let previous = interfaceCounterSnapshot {
        provider: "fixture",
        records: vec![interfaceCounters {
            interfaceIndex: 1,
            nativeInterfaceId: Some(10),
            receivedBytes: Some(100),
            sentBytes: Some(50),
            receivedErrors: Some(0),
            sentErrors: None,
            receivedDrops: Some(5),
            sentDrops: Some(0),
            counterBits: Some(64),
            measurementBasis: "fixtureOctets",
        }],
        truncated: false,
        queryStarted: started,
        queryFinished: started + Duration::from_millis(10),
    };
    let mut current = previous.clone();
    current.queryStarted += Duration::from_secs(2);
    current.queryFinished += Duration::from_secs(2);
    current.records[0].receivedBytes = Some(500);
    current.records[0].sentBytes = Some(50);
    current.records[0].receivedDrops = Some(2);
    (previous, current)
}
#[test]
fn queryTimedChangesPreserveZeroMissingAndDecreases() {
    use unifinet::system::counters::{compareInterfaceCounters, counterChange};
    let (before, after) = snapshots();
    let result = compareInterfaceCounters(&before, &after, 1, true).unwrap();
    assert_eq!(result.elapsed, Duration::from_secs(2));
    assert_eq!(result.previousQueryDuration, Duration::from_millis(10));
    assert_eq!(result.currentQueryDuration, Duration::from_millis(10));
    assert_eq!(
        result.receivedBytes,
        counterChange::available {
            delta: 400,
            perSecond: 200.0
        }
    );
    assert_eq!(
        result.sentBytes,
        counterChange::available {
            delta: 0,
            perSecond: 0.0
        }
    );
    assert_eq!(
        result.receivedErrors,
        counterChange::available {
            delta: 0,
            perSecond: 0.0
        }
    );
    assert_eq!(result.sentErrors, counterChange::unavailable);
    assert_eq!(result.receivedDrops, counterChange::decreased);
    assert_eq!(
        result.sentDrops,
        counterChange::available {
            delta: 0,
            perSecond: 0.0
        }
    );
}
#[test]
fn comparisonRejectsUnknownContinuityAndIncompatibleSources() {
    use unifinet::system::counters::compareInterfaceCounters;
    let (before, after) = snapshots();
    assert_eq!(
        compareInterfaceCounters(&before, &after, 1, false)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    for mode in 0..9 {
        let mut changed = after.clone();
        match mode {
            0 => changed.provider = "different",
            1 => changed.records[0].measurementBasis = "different",
            2 => changed.records[0].counterBits = Some(32),
            3 => changed.records[0].nativeInterfaceId = Some(11),
            4 => changed.records[0].nativeInterfaceId = None,
            5 => changed.records.push(changed.records[0].clone()),
            6 => changed.queryStarted = before.queryStarted,
            7 => changed.queryStarted = changed.queryFinished + Duration::from_secs(1),
            _ => changed.queryFinished = before.queryFinished,
        }
        assert!(
            compareInterfaceCounters(&before, &changed, 1, true).is_err(),
            "mode {mode}"
        );
    }
    let mut missing = after.clone();
    missing.records.clear();
    missing.truncated = true;
    assert_eq!(
        compareInterfaceCounters(&before, &missing, 1, true)
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
}
#[test]
fn comparisonNeverInfersWrapOrContinuityFromAnIndex() {
    use unifinet::system::counters::{compareInterfaceCounters, counterChange};
    let (mut before, mut after) = snapshots();
    for row in [&mut before.records[0], &mut after.records[0]] {
        row.nativeInterfaceId = None;
        row.counterBits = Some(32);
    }
    before.records[0].receivedBytes = Some(u32::MAX as u64);
    after.records[0].receivedBytes = Some(100);
    assert_eq!(
        compareInterfaceCounters(&before, &after, 1, true)
            .unwrap()
            .receivedBytes,
        counterChange::decreased
    );
    after.records[0].receivedBytes = Some(u32::MAX as u64 + 1);
    assert_eq!(
        compareInterfaceCounters(&before, &after, 1, true)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    before.records[0].counterBits = Some(48);
    after.records[0].counterBits = Some(48);
    assert_eq!(
        compareInterfaceCounters(&before, &after, 1, true)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
}
