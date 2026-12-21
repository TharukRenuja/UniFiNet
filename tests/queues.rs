#![cfg(all(feature = "queueInfo", target_os = "linux"))]
#![allow(non_snake_case)]
use std::time::Duration;
use unifinet::system::queues::listQueueDisciplines;
#[test]
fn nativeQueues() {
    let snapshot = listQueueDisciplines(Duration::from_secs(3), 16384).unwrap();
    assert!(!snapshot.truncated);
    assert!(snapshot.queryFinished >= snapshot.queryStarted);
    let mut seen = std::collections::HashSet::new();
    for row in &snapshot.records {
        assert!(row.interfaceIndex > 0);
        assert!(seen.insert((row.interfaceIndex, row.nativeParent, row.nativeHandle)));
    }
    let limited = listQueueDisciplines(Duration::from_secs(3), 1).unwrap();
    assert!(limited.records.len() <= 1);
}

#[cfg(feature = "queueControl")]
#[test]
#[ignore = "Disposable mapped-user/network namespace only"]
fn isolatedPriorityQueue() {
    use unifinet::control::queues::{
        createPriorityQueue, priorityQueueRequest, removePriorityQueue,
    };
    assert_eq!(
        std::env::var("unifinetPriorityProof").as_deref(),
        Ok("isolated")
    );
    let mapping = std::fs::read_to_string("/proc/self/uid_map").unwrap();
    let fields: Vec<u64> = mapping
        .split_whitespace()
        .map(|value| value.parse().unwrap())
        .collect();
    assert_eq!(fields.len(), 3);
    assert_eq!(fields[0], 0);
    assert!(fields[1] > 0);
    assert_eq!(fields[2], 1);
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net").unwrap(),
        std::path::PathBuf::from(std::env::var("unifinetPriorityOriginalNet").unwrap())
    );
    let request = priorityQueueRequest {
        interfaceIndex: 1,
        handle: 0x23450000,
        bands: 3,
        priorityMap: [1; 16],
    };
    let timeout = Duration::from_secs(3);
    createPriorityQueue(timeout, request).unwrap();
    assert!(createPriorityQueue(timeout, request).is_err());
    let snapshot = listQueueDisciplines(timeout, 16384).unwrap();
    assert!(!snapshot.truncated);
    assert!(snapshot.records.iter().any(|row| row.interfaceIndex == 1
        && row.nativeHandle == request.handle
        && row.nativeKind.as_deref() == Some("prio")));
    let row = snapshot
        .records
        .iter()
        .find(|row| row.interfaceIndex == 1 && row.nativeHandle == request.handle)
        .unwrap();
    let options = row.priorityBands.as_ref().unwrap();
    assert_eq!(options.bands, request.bands);
    assert_eq!(options.priorityMap, request.priorityMap);
    assert!(removePriorityQueue(timeout, 1, 0x23460000).is_err());
    removePriorityQueue(timeout, 1, request.handle).unwrap();
    let fair = unifinet::control::queues::fairQueueRequest {
        interfaceIndex: 1,
        handle: request.handle,
        packetLimit: 1024,
        memoryLimitBytes: 1048576,
        targetMicros: 5000,
        intervalMicros: 100000,
        ecn: true,
    };
    unifinet::control::queues::createFairQueue(timeout, fair).unwrap();
    let rows = listQueueDisciplines(timeout, 16384).unwrap();
    let settings = rows
        .records
        .iter()
        .find(|row| row.nativeHandle == fair.handle && row.interfaceIndex == 1)
        .unwrap()
        .fairQueue
        .as_ref()
        .unwrap();
    assert!(settings.targetMicros.unwrap().abs_diff(fair.targetMicros) <= 1);
    assert!(
        settings
            .intervalMicros
            .unwrap()
            .abs_diff(fair.intervalMicros)
            <= 1
    );
    assert_eq!(settings.packetLimit, Some(fair.packetLimit));
    assert_eq!(settings.memoryLimitBytes, Some(fair.memoryLimitBytes));
    assert_eq!(settings.ecn, Some(true));
    unifinet::control::queues::removeFairQueue(timeout, 1, fair.handle).unwrap();

    for (kind, expected) in [
        (
            unifinet::control::queues::fifoQueueKind::packets,
            unifinet::system::queues::fifoCapacity::packets(64),
        ),
        (
            unifinet::control::queues::fifoQueueKind::bytes,
            unifinet::system::queues::fifoCapacity::bytes(64),
        ),
    ] {
        unifinet::control::queues::createFifoQueue(
            timeout,
            unifinet::control::queues::fifoQueueRequest {
                interfaceIndex: 1,
                handle: request.handle,
                kind,
                limit: 64,
            },
        )
        .unwrap();
        let rows = listQueueDisciplines(timeout, 16384).unwrap();
        assert!(!rows.truncated);
        assert_eq!(
            rows.records
                .iter()
                .find(|row| row.interfaceIndex == 1 && row.nativeHandle == request.handle)
                .unwrap()
                .fifoCapacity,
            Some(expected)
        );
        unifinet::control::queues::removeFifoQueue(timeout, 1, request.handle, kind).unwrap();
    }

    let snapshot = listQueueDisciplines(timeout, 16384).unwrap();
    assert!(!snapshot.truncated);
    assert!(
        !snapshot
            .records
            .iter()
            .any(|row| row.interfaceIndex == 1 && row.nativeHandle == request.handle)
    );
}

/// Disposable mapped-user/network namespace only; never runs in the host namespace.
#[cfg(all(feature = "queueControl", feature = "queueInfo"))]
#[test]
#[ignore = "Disposable mapped-user/network namespace only"]
fn netemIsolated() {
    use std::{process::Command, time::Duration};
    use unifinet::{
        control::{
            networkChangeError,
            queues::{
                createNetemQueue, createPriorityQueue, netemQueueRequest, priorityQueueRequest,
                removeNetemQueue, removePriorityQueue,
            },
        },
        system::queues::listQueueDisciplines,
    };
    assert_eq!(
        std::env::var("unifinetQueueProof").as_deref(),
        Ok("isolated")
    );
    let mapping = std::fs::read_to_string("/proc/self/uid_map")
        .unwrap()
        .split_whitespace()
        .map(|v| v.parse::<u64>().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(mapping.len(), 3);
    assert_eq!(mapping[0], 0);
    assert!(mapping[1] > 0);
    assert_eq!(mapping[2], 1);
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net").unwrap(),
        std::path::PathBuf::from(std::env::var("unifinetQueueOriginalNet").unwrap())
    );
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(15));
        std::process::exit(124);
    });
    assert!(
        Command::new("ip")
            .args(["link", "set", "dev", "lo", "up"])
            .status()
            .unwrap()
            .success()
    );
    let name = std::ffi::CString::new("lo").unwrap();
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    assert_ne!(index, 0);
    let timeout = Duration::from_secs(5);
    let request = netemQueueRequest {
        interfaceIndex: index,
        delayMicros: 20_000,
        jitterMicros: Some(5_000),
        lossPercent: Some(10),
        limitPackets: 64,
    };
    createNetemQueue(timeout, request).unwrap();
    let rows = listQueueDisciplines(timeout, 16384).unwrap();
    assert!(!rows.truncated);
    let row = rows
        .records
        .iter()
        .find(|row| row.interfaceIndex == index && row.nativeKind.as_deref() == Some("netem"))
        .unwrap();
    let handle = row.nativeHandle;
    assert_ne!(handle, 0);
    assert_eq!(handle & 0xffff, 0);
    // Exclusive create: the identical request is refused with the native EEXIST retained.
    let duplicate = createNetemQueue(timeout, request).unwrap_err();
    assert_eq!(
        duplicate
            .get_ref()
            .unwrap()
            .downcast_ref::<networkChangeError>()
            .unwrap()
            .nativeOsError,
        Some(libc::EEXIST)
    );
    let wrongHandle = if handle == 0x10000 { 0x20000 } else { 0x10000 };
    assert!(removeNetemQueue(timeout, index, wrongHandle).is_err());
    assert!(
        listQueueDisciplines(timeout, 16384)
            .unwrap()
            .records
            .iter()
            .any(|row| row.interfaceIndex == index && row.nativeHandle == handle)
    );
    removeNetemQueue(timeout, index, handle).unwrap();
    assert!(
        !listQueueDisciplines(timeout, 16384)
            .unwrap()
            .records
            .iter()
            .any(|row| row.interfaceIndex == index && row.nativeKind.as_deref() == Some("netem"))
    );

    createPriorityQueue(
        timeout,
        priorityQueueRequest {
            interfaceIndex: index,
            handle,
            bands: 2,
            priorityMap: [0; 16],
        },
    )
    .unwrap();
    assert!(removeNetemQueue(timeout, index, handle).is_err());
    removePriorityQueue(timeout, index, handle).unwrap();
}
