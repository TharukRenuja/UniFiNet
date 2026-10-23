#![cfg(all(feature = "tunnel", windows))]
#![allow(non_snake_case)]
use unifinet::control::tunnels::createWintunPacketDevice;
#[test]
#[ignore = "Explicit trusted Wintun DLL and driver/name side-effect authorization required"]
fn nativeSession() {
    assert_eq!(
        std::env::var("unifinetWintunProof").as_deref(),
        Ok("allowDriverChanges")
    );
    let path = std::path::PathBuf::from(std::env::var_os("unifinetWintunDll").unwrap());
    let name = std::env::var("unifinetWintunName").unwrap();
    // Operator explicitly vouches for trusted DLL/dependencies/ABI and install side effects.
    let mut device = unsafe { createWintunPacketDevice(&path, &name, 0x20000) }.unwrap();
    assert!(device.tryReceive(0).is_err());
    assert!(device.trySend(0x800, &[]).is_err());
    match device.tryReceive(65535) {
        Ok(packet) => assert!(!packet.bytes.is_empty()),
        Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock),
    }
    let _ = device
        .waitReadable(std::time::Duration::from_millis(1))
        .unwrap();
    drop(device);
}
