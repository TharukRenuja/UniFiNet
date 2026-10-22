#![cfg(feature = "wifiScan")]
#![allow(non_snake_case)]
use std::{io, time::Duration};
use unifinet::system::wifi::requestNetworkManagerWifiScan;
#[test]
fn invalidScanDeadlinesNeverSubmit() {
    for timeout in [Duration::ZERO, Duration::MAX] {
        assert_eq!(
            requestNetworkManagerWifiScan(timeout, ":1.42", "/devices/wifi")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
#[cfg(not(target_os = "linux"))]
#[test]
fn explicitScanProviderIsUnsupported() {
    assert_eq!(
        requestNetworkManagerWifiScan(Duration::from_secs(1), ":1.42", "/devices/wifi")
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}
#[cfg(target_os = "linux")]
#[test]
fn invalidNativeTargetsFailBeforeBusConnection() {
    use unifinet::system::wifi::networkManagerScanError;
    for (owner, path) in [
        ("org.freedesktop.NetworkManager", "/devices/wifi"),
        (":1.42", "/"),
        (":1.42", "relative"),
        (":1.42", "/bad-path"),
    ] {
        let error = requestNetworkManagerWifiScan(Duration::from_secs(1), owner, path).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(
            !error
                .get_ref()
                .unwrap()
                .downcast_ref::<networkManagerScanError>()
                .unwrap()
                .submissionAttempted
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "explicit active RF scan request; ordinary user must choose to run this gate"]
fn nativeNetworkManagerScanAcknowledgment() {
    use unifinet::system::wifi::listNetworkManagerWifiDevices;
    let snapshot = listNetworkManagerWifiDevices(Duration::from_secs(5), 1024).unwrap();
    let device = snapshot
        .devices
        .first()
        .expect("this explicit gate requires an ordinary Wi-Fi device");
    let receipt = requestNetworkManagerWifiScan(
        Duration::from_secs(5),
        &snapshot.nativeOwner,
        &device.nativeObjectPath,
    )
    .unwrap();
    assert_eq!(receipt.nativeOwner, snapshot.nativeOwner);
    assert_eq!(receipt.nativeDevicePath, device.nativeObjectPath);
    assert!(receipt.previousLastScanBootMs >= -1);
    println!("request acknowledged; completion unverified; target identity omitted");
}

#[cfg(feature = "wifiScanAsync")]
#[test]
fn asyncFacadeValidatesBeforeNativeWork() {
    use unifinet::system::wifi::requestNetworkManagerWifiScanAndWait;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            for timeout in [Duration::ZERO, Duration::MAX] {
                assert_eq!(
                    requestNetworkManagerWifiScanAndWait(timeout, ":1.42", "/devices/wifi")
                        .await
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::InvalidInput
                );
            }
            #[cfg(not(target_os = "linux"))]
            assert_eq!(
                requestNetworkManagerWifiScanAndWait(
                    Duration::from_secs(1),
                    ":1.42",
                    "/devices/wifi"
                )
                .await
                .unwrap_err()
                .kind(),
                io::ErrorKind::Unsupported
            );
            #[cfg(target_os = "linux")]
            assert_eq!(
                requestNetworkManagerWifiScanAndWait(
                    Duration::from_secs(1),
                    "invalid",
                    "/devices/wifi"
                )
                .await
                .unwrap_err()
                .kind(),
                io::ErrorKind::InvalidInput
            );
        });
}

#[cfg(all(target_os = "linux", feature = "wifiScanAsync"))]
#[test]
#[ignore = "explicit active RF scan and scan-finished observation; ordinary user opt-in"]
fn nativeNetworkManagerScanObservation() {
    use unifinet::system::wifi::{
        listNetworkManagerWifiDevices, requestNetworkManagerWifiScanAndWait,
    };
    let snapshot = listNetworkManagerWifiDevices(Duration::from_secs(5), 1024).unwrap();
    let device = snapshot
        .devices
        .first()
        .expect("this explicit gate requires an ordinary Wi-Fi device");
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let observed=requestNetworkManagerWifiScanAndWait(Duration::from_secs(30),&snapshot.nativeOwner,&device.nativeObjectPath).await.unwrap();
        assert!(observed.observedLastScanBootMs>observed.receipt.previousLastScanBootMs);
        println!("request acknowledged; later scan-finished timestamp observed; target identity omitted; causal attribution unverified");
    });
}
