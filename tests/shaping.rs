#![cfg(all(feature = "queueControl", feature = "queueInfo", target_os = "linux"))]
#![allow(non_snake_case)]
use std::{process::Command, time::Duration};
use unifinet::{
    control::queues::{createTokenBucket, removeTokenBucket, tbfRequest},
    system::queues::listQueueDisciplines,
};
#[test]
#[ignore = "Disposable mapped-user/network namespace only"]
fn isolatedShaping() {
    assert_eq!(
        std::env::var("unifinetShapingProof").as_deref(),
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
        std::path::PathBuf::from(std::env::var("unifinetShapingOriginalNet").unwrap())
    );
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(15));
        std::process::exit(124);
    });
    assert!(
        Command::new("ip")
            .args(["link", "add", "ufshape", "type", "dummy"])
            .status()
            .unwrap()
            .success()
    );
    let name = std::ffi::CString::new("ufshape").unwrap();
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    assert_ne!(index, 0);
    let timeout = Duration::from_secs(2);
    let request = tbfRequest {
        interfaceIndex: index,
        handle: 0x12340000,
        rateBytesPerSecond: 1_000_000,
        burstBytes: 65536,
        backlogBytes: 131072,
    };
    createTokenBucket(timeout, request).unwrap();
    let rows = listQueueDisciplines(timeout, 16384).unwrap();
    assert!(!rows.truncated);
    assert!(rows.records.iter().any(|r| r.interfaceIndex == index
        && r.nativeHandle == request.handle
        && r.nativeKind.as_deref() == Some("tbf")));
    let error = createTokenBucket(
        timeout,
        tbfRequest {
            handle: 0x23450000,
            ..request
        },
    )
    .unwrap_err();
    let detail = error
        .get_ref()
        .unwrap()
        .downcast_ref::<unifinet::control::networkChangeError>()
        .unwrap();
    assert_eq!(detail.nativeOsError, Some(libc::EEXIST));
    let rows = listQueueDisciplines(timeout, 16384).unwrap();
    assert!(
        rows.records
            .iter()
            .any(|r| r.interfaceIndex == index && r.nativeHandle == request.handle)
    );
    removeTokenBucket(timeout, index, request.handle).unwrap();
    assert!(
        !listQueueDisciplines(timeout, 16384)
            .unwrap()
            .records
            .iter()
            .any(|r| r.interfaceIndex == index && r.nativeHandle == request.handle)
    );
    assert!(
        Command::new("ip")
            .args(["link", "del", "ufshape"])
            .status()
            .unwrap()
            .success()
    );
}
