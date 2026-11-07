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
