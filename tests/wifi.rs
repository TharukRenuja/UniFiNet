#![cfg(feature = "wifiInfo")]
#![allow(non_snake_case)]
use std::{io, time::Duration};
use unifinet::system::wifi::readNetworkManagerRadioState;
#[test]
fn invalidRadioDeadlines() {
    for timeout in [Duration::ZERO, Duration::MAX] {
        assert_eq!(
            readNetworkManagerRadioState(timeout).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
#[cfg(target_os = "linux")]
#[test]
#[ignore = "explicit ordinary-user host NetworkManager read"]
fn nativeRadioRead() {
    let state = readNetworkManagerRadioState(Duration::from_secs(3)).unwrap();
    assert_eq!(state.provider, "networkManager");
    println!("{state:?}");
}
#[cfg(not(target_os = "linux"))]
#[test]
fn explicitUnsupportedProvider() {
    assert_eq!(
        readNetworkManagerRadioState(Duration::from_secs(1))
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}
