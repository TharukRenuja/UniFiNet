#![cfg(feature = "icmp")]
#![allow(non_snake_case)]
use std::{io, time::Duration};
use unifinet::diagnostics::icmp::{probeIcmp, probeIcmpSized};
#[test]
fn invalidTargetsAndDeadlinesDoNotProbe() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            for size in [65508, usize::MAX] {
                assert_eq!(
                    probeIcmpSized("127.0.0.1".parse().unwrap(), Duration::from_secs(1), size)
                        .await
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::InvalidInput
                );
            }
            for target in [
                "0.0.0.0",
                "::",
                "255.255.255.255",
                "224.0.0.1",
                "ff02::1",
                "fe80::1",
                "::ffff:127.0.0.1",
            ] {
                assert_eq!(
                    probeIcmp(target.parse().unwrap(), Duration::from_secs(1))
                        .await
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::InvalidInput
                );
            }
            for timeout in [Duration::ZERO, Duration::MAX] {
                assert_eq!(
                    probeIcmp("127.0.0.1".parse().unwrap(), timeout)
                        .await
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::InvalidInput
                );
            }
        });
}
#[test]
#[ignore = "Opt-in active ICMP loopback probe; native permission is required"]
fn loopbackEchoAndOwnedCleanup() {
    assert_eq!(
        std::env::var("unifinetIcmpProof").as_deref(),
        Ok("loopback"),
        "Only the explicit loopback proof is allowed"
    );
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            #[cfg(target_os = "linux")]
            let socketCount = || {
                std::fs::read_dir("/proc/self/fd")
                    .unwrap()
                    .map(|entry| {
                        let path = std::fs::read_link(entry.unwrap().path()).unwrap();
                        path.to_string_lossy().starts_with("socket:[")
                    })
                    .filter(|value| *value)
                    .count()
            };
            #[cfg(target_os = "linux")]
            let before = socketCount();
            for target in ["127.0.0.1", "::1"] {
                let target = target.parse().unwrap();
                let report = probeIcmp(target, Duration::from_secs(2)).await.unwrap();
                let response = report.response.unwrap();
                assert!(response.echoReply);
                assert_eq!(response.source, target);
                assert_eq!(response.icmpCode, 0);
                assert!(response.roundTrip <= report.elapsed);
                for size in [0, 1, 1400, 4096] {
                    let report = probeIcmpSized(target, Duration::from_secs(2), size)
                        .await
                        .unwrap();
                    let response = report.response.unwrap();
                    assert!(response.echoReply);
                    assert_eq!(response.source, target);
                    assert_eq!(response.icmpCode, 0);
                }
                for _ in 0..8 {
                    tokio::task::yield_now().await;
                }
            }
            #[cfg(target_os = "linux")]
            assert_eq!(
                socketCount(),
                before,
                "Probe-owned sockets must close after receive-task cancellation"
            );
        });
}
