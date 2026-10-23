#![cfg(all(feature = "tunnel", target_os = "macos"))]
#![allow(non_snake_case)]
use unifinet::control::tunnels::{createPacketDevice, packetLayer};
#[test]
#[ignore = "Explicit native privileged temporary utun lifecycle proof only"]
fn nativeLifecycle() {
    assert_eq!(
        std::env::var("unifinetTunnelProof").as_deref(),
        Ok("temporary")
    );
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let name = std::env::var("unifinetTunnelName").unwrap();
    let native = std::ffi::CString::new(name.clone()).unwrap();
    assert_eq!(
        unsafe { libc::if_nametoindex(native.as_ptr()) },
        0,
        "Choose an unused utunN; never reuse a live interface"
    );
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_secs(20));
        std::process::exit(124);
    });
    let mut device = createPacketDevice(&name, packetLayer::ip).unwrap();
    let index = unsafe { libc::if_nametoindex(native.as_ptr()) };
    assert_ne!(index, 0);
    assert!(createPacketDevice(&name, packetLayer::ip).is_err());
    assert_eq!(unsafe { libc::if_nametoindex(native.as_ptr()) }, index);
    assert!(device.tryReceive(0).is_err());
    assert!(device.trySend(1, &[1]).is_err());
    drop(device);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while unsafe { libc::if_nametoindex(native.as_ptr()) } != 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "utun asynchronous cleanup not observed"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}
