#![cfg(all(feature = "tunnel", target_os = "linux"))]
#![allow(non_snake_case)]
use unifinet::control::tunnels::{createPacketDevice, packetLayer};
#[test]
#[ignore = "Requires explicitly isolated mapped-user/network namespace and /dev/net/tun"]
fn isolatedLifecycle() {
    assert_eq!(
        std::env::var("unifinetTunnelProof").as_deref(),
        Ok("isolated")
    );
    assert_eq!(unsafe { libc::geteuid() }, 0);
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
        std::path::PathBuf::from(std::env::var("unifinetTunnelOriginalNet").unwrap())
    );
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_secs(15));
        std::process::exit(124);
    });
    for layer in [packetLayer::ip, packetLayer::ethernet] {
        let name = std::ffi::CString::new("unifinet-test").unwrap();
        assert_eq!(unsafe { libc::if_nametoindex(name.as_ptr()) }, 0);
        let mut device = createPacketDevice("unifinet-test", layer).unwrap();
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        assert_ne!(index, 0);
        assert_eq!(
            createPacketDevice("unifinet-test", layer)
                .err()
                .unwrap()
                .raw_os_error(),
            Some(libc::EBUSY)
        );
        assert_eq!(unsafe { libc::if_nametoindex(name.as_ptr()) }, index);
        assert!(device.tryReceive(0).is_err());
        // A down device may return a native state error rather than WouldBlock.
        assert!(device.tryReceive(64).is_err());
        assert!(device.trySend(0x800, &[]).is_err());
        drop(device);
        assert_eq!(unsafe { libc::if_nametoindex(name.as_ptr()) }, 0);
    }
}
