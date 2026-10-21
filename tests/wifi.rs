#![cfg(feature = "wifiInfo")]
#![allow(non_snake_case)]
use std::{io, time::Duration};
use unifinet::system::wifi::{
    listNetworkManagerWifiDevices, readNetworkManagerRadioState, readWifiRadioState,
    wifiRadioSnapshot, windowsWifiInterface,
};
#[test]
fn invalidRadioDeadlines() {
    for (timeout, maxRecords) in [
        (Duration::ZERO, 1),
        (Duration::MAX, 1),
        (Duration::from_secs(1), 0),
        (Duration::from_secs(1), 1025),
    ] {
        assert_eq!(
            listNetworkManagerWifiDevices(timeout, maxRecords)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    for timeout in [Duration::ZERO, Duration::MAX] {
        assert_eq!(
            readWifiRadioState(timeout).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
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
    let snapshot = readWifiRadioState(Duration::from_secs(3)).unwrap();
    assert!(matches!(
        snapshot,
        wifiRadioSnapshot::networkManagerGlobal(_)
    ));
    println!("{state:?}");
}
#[cfg(not(target_os = "linux"))]
#[test]
fn explicitUnsupportedProvider() {
    assert_eq!(
        listNetworkManagerWifiDevices(Duration::from_secs(1), 1)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
    assert_eq!(
        readNetworkManagerRadioState(Duration::from_secs(1))
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}

#[test]
fn persistentAdapterIdentityIsRedacted() {
    let interface = windowsWifiInterface {
        nativeGuid: "sensitive-adapter-id".into(),
        nativeState: 1,
        phys: vec![],
    };
    let snapshot = wifiRadioSnapshot::windowsInterfaces {
        interfaces: vec![interface],
    };
    let debug = format!("{snapshot:?}");
    assert!(!debug.contains("sensitive-adapter-id"));
    assert!(debug.contains("<redacted>"));
}
#[cfg(target_os = "windows")]
#[test]
#[ignore = "explicit ordinary-user Native Wi-Fi host read; requires WLAN service"]
fn nativeWindowsRadioRead() {
    let result = readWifiRadioState(Duration::from_secs(5)).unwrap();
    let wifiRadioSnapshot::windowsInterfaces { interfaces } = result else {
        panic!("wrong native provider")
    };
    assert!(interfaces.len() <= 1024);
    for interface in &interfaces {
        assert_eq!(interface.nativeGuid.len(), 36);
        assert!(interface.phys.len() <= 64);
    }
    println!("interfaces={}; radio snapshot complete", interfaces.len());
}
#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
#[test]
fn nativeRadioUnsupportedIsExplicit() {
    assert_eq!(
        readWifiRadioState(Duration::from_secs(1))
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "explicit ordinary-user CoreWLAN host read; needs native macOS"]
fn nativeMacosRadioRead() {
    let snapshot = readWifiRadioState(Duration::from_secs(5)).unwrap();
    let wifiRadioSnapshot::macosInterfaces { interfaces } = snapshot else {
        panic!("wrong native provider")
    };
    assert!(interfaces.len() <= 1024);
    for interface in &interfaces {
        assert!(!interface.interfaceName.is_empty());
    }
    println!(
        "interfaces={}; ambiguous power reports retained",
        interfaces.len()
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "explicit ordinary-user passive NetworkManager device read"]
fn nativeWifiDeviceRead() {
    let snapshot = listNetworkManagerWifiDevices(Duration::from_secs(3), 1024).unwrap();
    assert_eq!(snapshot.provider, "networkManager");
    assert!(!snapshot.truncated);
    assert!(snapshot.devices.len() <= 1024);
    for device in &snapshot.devices {
        assert!(device.lastScanBootMs >= -1);
    }
    println!(
        "wifiDevices={}; passive metadata only",
        snapshot.devices.len()
    );
}
