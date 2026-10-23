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
