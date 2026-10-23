#![cfg(all(feature = "firewall", target_os = "linux"))]
#![allow(non_snake_case)]
use std::{net::UdpSocket, time::Duration};
use unifinet::{
    control::firewall::{createTransientBlocker, endpointBlock, endpointQuota},
    system::socketProtocol,
};
#[test]
#[ignore = "Fresh mapped-user/network namespace only"]
fn isolatedQuota() {
    assert_eq!(
        std::env::var("unifinetQuotaProof").as_deref(),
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
        std::path::PathBuf::from(std::env::var("unifinetQuotaOriginalNet").unwrap())
    );
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(15));
        std::process::exit(124);
    });
    assert!(
        std::process::Command::new("ip")
            .args(["link", "set", "lo", "up"])
            .status()
            .unwrap()
            .success()
    );
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.connect(receiver.local_addr().unwrap()).unwrap();
    let mut controller = createTransientBlocker().unwrap();
    let rule = endpointQuota {
        endpoint: endpointBlock {
            address: "127.0.0.1".parse().unwrap(),
            port: receiver.local_addr().unwrap().port(),
            protocol: socketProtocol::udp,
        },
        budgetBytes: 256,
    };
    controller.replaceQuotas(&[rule.clone()]).unwrap();
    let mut bytes = [0u8; 256];
    // Each controlled IPv4 datagram has100payload+28IP/UDPbytes.
    sender.send(&[1; 100]).unwrap();
    assert_eq!(receiver.recv(&mut bytes).unwrap(), 100);
    sender.send(&[2; 100]).unwrap();
    assert_eq!(
        receiver.recv(&mut bytes).unwrap(),
        100,
        "Current host permits exact-boundary packet"
    );
    match sender.send(&[3; 100]) {
        Ok(n) => assert_eq!(n, 100),
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied),
    };
    assert!(receiver.recv(&mut bytes).is_err());
    assert!(
        controller
            .replaceQuotas(&[endpointQuota {
                budgetBytes: 0,
                ..rule.clone()
            }])
            .is_err()
    );
    match sender.send(&[4; 100]) {
        Ok(n) => assert_eq!(n, 100),
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied),
    };
    assert!(
        receiver.recv(&mut bytes).is_err(),
        "Invalid replacement must preserve exhausted policy"
    );
    controller.replaceQuotas(&[rule]).unwrap();
    sender.send(&[5; 100]).unwrap();
    assert_eq!(receiver.recv(&mut bytes).unwrap(), 100);
    drop(controller);
    sender.send(&[6; 100]).unwrap();
    assert_eq!(receiver.recv(&mut bytes).unwrap(), 100);
}
