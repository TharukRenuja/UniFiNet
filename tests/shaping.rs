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
            .args([
                "link", "add", "ufshape", "type", "veth", "peer", "name", "ufpeer"
            ])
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
    assert!(removeFairQueue(timeout, index, request.handle).is_err());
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
    for name in ["ufshape", "ufpeer"] {
        assert!(
            Command::new("ip")
                .args(["link", "set", name, "up"])
                .status()
                .unwrap()
                .success()
        );
    }
    createTokenBucket(
        timeout,
        tbfRequest {
            rateBytesPerSecond: 32768,
            burstBytes: 4096,
            backlogBytes: 262144,
            ..request
        },
    )
    .unwrap();
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    fn packetSocket(name: &str) -> OwnedFd {
        let raw = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                (0x88b5u16.to_be()) as i32,
            )
        };
        assert!(raw >= 0);
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        address.sll_family = libc::AF_PACKET as u16;
        address.sll_protocol = 0x88b5u16.to_be();
        address.sll_ifindex =
            unsafe { libc::if_nametoindex(std::ffi::CString::new(name).unwrap().as_ptr()) } as i32;
        assert_eq!(
            unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    (&address as *const libc::sockaddr_ll).cast(),
                    std::mem::size_of_val(&address) as libc::socklen_t,
                )
            },
            0
        );
        let limit = libc::timeval {
            tv_sec: 5,
            tv_usec: 0,
        };
        assert_eq!(
            unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    (&limit as *const libc::timeval).cast(),
                    std::mem::size_of_val(&limit) as libc::socklen_t,
                )
            },
            0
        );
        fd
    }
    let receiver = packetSocket("ufpeer");
    let sender = packetSocket("ufshape");
    let started = std::time::Instant::now();
    let reader = std::thread::spawn(move || {
        let mut bytes = [0u8; 2048];
        for _ in 0..64 {
            assert_eq!(
                unsafe {
                    libc::recv(
                        receiver.as_raw_fd(),
                        bytes.as_mut_ptr().cast(),
                        bytes.len(),
                        0,
                    )
                },
                1038
            );
        }
    });
    let mut frame = vec![0u8; 1038];
    frame[..6].fill(255);
    frame[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
    frame[12..14].copy_from_slice(&0x88b5u16.to_be_bytes());
    for _ in 0..64 {
        assert_eq!(
            unsafe { libc::send(sender.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) },
            1038
        );
    }
    reader.join().unwrap();
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_secs(1) && elapsed < Duration::from_secs(5),
        "Unexpected shaped duration: {elapsed:?}"
    );
    println!("shapedFrames=64 frameBytes=1038 rateBytesPerSecond=32768 elapsed={elapsed:?}");
    removeTokenBucket(timeout, index, request.handle).unwrap();
    assert!(
        !listQueueDisciplines(timeout, 16384)
            .unwrap()
            .records
            .iter()
            .any(|r| r.interfaceIndex == index && r.nativeHandle == request.handle)
    );
    use unifinet::control::queues::{createFairQueue, fairQueueRequest, removeFairQueue};
    let fair = fairQueueRequest {
        interfaceIndex: index,
        handle: request.handle,
        packetLimit: 1024,
        memoryLimitBytes: 1048576,
        targetMicros: 5000,
        intervalMicros: 100000,
        ecn: true,
    };
    createFairQueue(timeout, fair).unwrap();
    assert!(
        listQueueDisciplines(timeout, 16384)
            .unwrap()
            .records
            .iter()
            .any(|row| row.interfaceIndex == index
                && row.nativeHandle == fair.handle
                && row.nativeKind.as_deref() == Some("fq_codel"))
    );
    assert!(createFairQueue(timeout, fair).is_err());
    assert!(removeTokenBucket(timeout, index, fair.handle).is_err());
    removeFairQueue(timeout, index, fair.handle).unwrap();
    assert!(
        !listQueueDisciplines(timeout, 16384)
            .unwrap()
            .records
            .iter()
            .any(|row| row.interfaceIndex == index && row.nativeHandle == fair.handle)
    );
    use unifinet::control::queues::{
        createFifoQueue, fifoQueueKind, fifoQueueRequest, removeFifoQueue,
    };
    for (kind, other, nativeKind, limit) in [
        (fifoQueueKind::packets, fifoQueueKind::bytes, "pfifo", 64),
        (fifoQueueKind::bytes, fifoQueueKind::packets, "bfifo", 65536),
    ] {
        let fifo = fifoQueueRequest {
            interfaceIndex: index,
            handle: request.handle,
            kind,
            limit,
        };
        createFifoQueue(timeout, fifo).unwrap();
        assert!(createFifoQueue(timeout, fifo).is_err());
        assert!(removeFifoQueue(timeout, index, fifo.handle, other).is_err());
        assert!(removeFairQueue(timeout, index, fifo.handle).is_err());
        assert!(
            listQueueDisciplines(timeout, 16384)
                .unwrap()
                .records
                .iter()
                .any(|row| row.interfaceIndex == index
                    && row.nativeHandle == fifo.handle
                    && row.nativeKind.as_deref() == Some(nativeKind))
        );
        removeFifoQueue(timeout, index, fifo.handle, kind).unwrap();
        assert!(
            !listQueueDisciplines(timeout, 16384)
                .unwrap()
                .records
                .iter()
                .any(|row| row.interfaceIndex == index && row.nativeHandle == fifo.handle)
        );
    }
    assert!(
        Command::new("ip")
            .args(["link", "del", "ufshape"])
            .status()
            .unwrap()
            .success()
    );
}
