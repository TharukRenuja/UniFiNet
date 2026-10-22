#![cfg(feature = "wifiAccess")]
#![allow(non_snake_case)]
use std::{io, time::Duration};
use unifinet::system::wifi::readMacosWifiLocationAccess;
#[test]
fn invalidStatusTimeoutsFailBeforeNativeWork() {
    for timeout in [Duration::ZERO, Duration::MAX] {
        assert_eq!(
            readMacosWifiLocationAccess(timeout).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
#[cfg(not(target_os = "macos"))]
#[test]
fn unsupportedNativeStatusProviderIsExplicit() {
    assert_eq!(
        readMacosWifiLocationAccess(Duration::from_secs(1))
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}
#[cfg(target_os = "macos")]
#[test]
#[ignore = "explicit read-only Core Location current-host status proof"]
fn nativeLocationStatusRead() {
    let status = readMacosWifiLocationAccess(Duration::from_secs(5)).unwrap();
    println!("{status:?}");
}
