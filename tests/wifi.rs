#![cfg(feature = "wifiInfo")]
#![allow(non_snake_case)]
use std::{io, time::Duration};
use unifinet::system::wifi::{
    listCachedWifiNetworks, listMacosWifiCache, listNetworkManagerAccessPoints,
    listNetworkManagerWifiDevices, listNetworkManagerWifiLinks, listWindowsWifiBss,
    listWindowsWifiLinks, readNetworkManagerRadioState, readWifiRadioState, wifiRadioSnapshot,
    windowsWifiInterface,
};
use unifinet::system::wifi::{listMacosWifiLinks, listWifiLinks, wifiLinkSnapshot};
#[test]
fn invalidRadioDeadlines() {
    for (timeout, maxRecords) in [
        (Duration::ZERO, 1),
        (Duration::MAX, 1),
        (Duration::from_secs(1), 0),
        (Duration::from_secs(1), 1025),
    ] {
        assert_eq!(
            listNetworkManagerWifiLinks(timeout, maxRecords)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            listMacosWifiLinks(timeout, maxRecords).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            listWifiLinks(timeout, maxRecords).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            listWindowsWifiLinks(timeout, maxRecords)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            listMacosWifiCache(timeout, maxRecords).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            listCachedWifiNetworks(timeout, maxRecords)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            listWindowsWifiBss(timeout, maxRecords).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            listNetworkManagerAccessPoints(timeout, maxRecords)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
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
        listNetworkManagerWifiLinks(Duration::from_secs(1), 1)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
    assert_eq!(
        listNetworkManagerAccessPoints(Duration::from_secs(1), 1)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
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

#[cfg(target_os = "linux")]
#[test]
#[ignore = "explicit sensitive ordinary-user cached Wi-Fi read; count-only output"]
fn nativeWifiCacheRead() {
    let snapshot = listCachedWifiNetworks(Duration::from_secs(5), 1024).unwrap();
    let unifinet::system::wifi::wifiNetworkSnapshot::networkManager(snapshot) = snapshot else {
        panic!("wrong native provider")
    };
    assert_eq!(snapshot.provider, "networkManager");
    assert!(snapshot.records.len() <= 1024);
    for record in &snapshot.records {
        assert!(record.ssid.len() <= 32);
        assert!(record.signalQualityPercent <= 100);
        assert!(record.lastSeenBootSeconds >= -1);
    }
    println!(
        "cachedRecords={}; identities omitted; no requested scan",
        snapshot.records.len()
    );
}

#[cfg(not(windows))]
#[test]
fn windowsBssIsExplicitlyUnsupported() {
    assert_eq!(
        listWindowsWifiBss(Duration::from_secs(1), 1)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}
#[cfg(windows)]
#[test]
#[ignore = "explicit sensitive Native Wi-Fi BSS read; OS may prompt for location"]
fn nativeWindowsBssRead() {
    let snapshot = listCachedWifiNetworks(Duration::from_secs(5), 1024).unwrap();
    let unifinet::system::wifi::wifiNetworkSnapshot::windowsNative(snapshot) = snapshot else {
        panic!("wrong native provider")
    };
    assert!(snapshot.records.len() <= 1024);
    for record in &snapshot.records {
        assert!(record.ssid.len() <= 32);
        assert!(record.informationElements.len() <= 2324);
    }
    println!(
        "BSS records={}; identities and IE content omitted",
        snapshot.records.len()
    );
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
#[test]
fn cachedNetworkProviderUnsupportedIsExplicit() {
    assert_eq!(
        listCachedWifiNetworks(Duration::from_secs(1), 1)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}

#[cfg(not(target_os = "macos"))]
#[test]
fn coreWlanCacheIsExplicitlyUnsupported() {
    assert_eq!(
        listMacosWifiCache(Duration::from_secs(1), 1)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}
#[cfg(target_os = "macos")]
#[test]
#[ignore = "explicit sensitive CoreWLAN cache read; ordinary signed-user context"]
fn nativeMacosWifiCacheRead() {
    let snapshot = listCachedWifiNetworks(Duration::from_secs(5), 1024).unwrap();
    let unifinet::system::wifi::wifiNetworkSnapshot::coreWlan(snapshot) = snapshot else {
        panic!("wrong native provider")
    };
    assert!(snapshot.records.len() <= 1024);
    for record in &snapshot.records {
        assert!(record.ssid.as_ref().is_none_or(|ssid| ssid.len() <= 32));
        assert!(
            record
                .informationElements
                .as_ref()
                .is_none_or(|data| data.len() <= 65536)
        );
    }
    println!(
        "cachedNetworks={}; unavailable identities retained; no requested scan",
        snapshot.records.len()
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "explicit ordinary-user current NetworkManager link read; counts only"]
fn nativeWifiLinksRead() {
    let wifiLinkSnapshot::networkManager(snapshot) =
        listWifiLinks(Duration::from_secs(5), 1024).unwrap()
    else {
        panic!("wrong link provider");
    };
    assert!(snapshot.links.len() <= 1024);
    for link in &snapshot.links {
        assert!(
            link.activeAccessPointPath
                .as_ref()
                .is_none_or(|path| path != "/" && path.len() <= 1024)
        );
    }
    println!("links={}; identities omitted", snapshot.links.len());
}

#[cfg(not(windows))]
#[test]
fn windowsLinksAreExplicitlyUnsupported() {
    assert_eq!(
        listWindowsWifiLinks(Duration::from_secs(1), 1)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}
#[cfg(windows)]
#[test]
#[ignore = "explicit sensitive Windows current-link query; OS may prompt for location"]
fn nativeWindowsWifiLinksRead() {
    let wifiLinkSnapshot::windowsNative(snapshot) =
        listWifiLinks(Duration::from_secs(5), 1024).unwrap()
    else {
        panic!("wrong link provider");
    };
    assert!(snapshot.links.len() <= 1024);
    for link in &snapshot.links {
        if let Some(connection) = &link.connection {
            assert!(connection.ssid.len() <= 32);
            assert!(connection.signalQualityPercent <= 100);
        }
    }
    println!("links={}; identities omitted", snapshot.links.len());
}

#[cfg(not(target_os = "macos"))]
#[test]
fn macosLinksAreExplicitlyUnsupported() {
    assert_eq!(
        listMacosWifiLinks(Duration::from_secs(1), 1)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}
#[cfg(target_os = "macos")]
#[test]
#[ignore = "explicit sensitive CoreWLAN current-link read; native consent/signing context"]
fn nativeMacosWifiLinksRead() {
    let wifiLinkSnapshot::coreWlan(snapshot) = listWifiLinks(Duration::from_secs(5), 1024).unwrap()
    else {
        panic!("wrong link provider");
    };
    assert!(snapshot.links.len() <= 1024);
    for link in &snapshot.links {
        assert!(link.ssid.as_ref().is_none_or(|ssid| ssid.len() <= 32));
        assert!(link.transmitRateMbps.is_finite() && link.transmitRateMbps >= 0.0);
    }
    println!("links={}; identities omitted", snapshot.links.len());
}
