#![cfg(feature = "wifiScan")]
#![allow(non_snake_case)]
use std::{io, time::Duration};
use unifinet::system::wifi::requestWindowsWifiScanAndWait;
use unifinet::system::wifi::{
    requestMacosWifiScan, requestNetworkManagerWifiScan, requestWifiScan, requestWindowsWifiScan,
    scanMacosWifiNetworks, wifiScanTarget,
};
#[test]
fn invalidScanDeadlinesNeverSubmit() {
    for timeout in [Duration::ZERO, Duration::MAX] {
        assert_eq!(
            requestWindowsWifiScanAndWait(timeout, "01234567-89ab-cdef-0123-456789abcdef")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            requestMacosWifiScan(timeout, "en0").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            scanMacosWifiNetworks(timeout, "en0", 1).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            requestWindowsWifiScan(timeout, "01234567-89ab-cdef-0123-456789abcdef")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        for target in [
            wifiScanTarget::networkManager {
                nativeOwner: ":1.42".into(),
                nativeDevicePath: "/devices/wifi".into(),
            },
            wifiScanTarget::windowsNative {
                nativeInterfaceGuid: "01234567-89ab-cdef-0123-456789abcdef".into(),
            },
        ] {
            assert_eq!(
                requestWifiScan(timeout, &target).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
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
        requestWifiScan(
            Duration::from_secs(1),
            &wifiScanTarget::networkManager {
                nativeOwner: ":1.42".into(),
                nativeDevicePath: "/devices/wifi".into()
            }
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::Unsupported
    );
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

#[cfg(not(windows))]
#[test]
fn windowsScanTargetIsExplicitlyUnsupported() {
    let target = wifiScanTarget::windowsNative {
        nativeInterfaceGuid: "01234567-89ab-cdef-0123-456789abcdef".into(),
    };
    assert_eq!(
        requestWifiScan(Duration::from_secs(1), &target)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}
#[test]
fn sharedScanTargetsAndReceiptsRedactIdentity() {
    use unifinet::system::wifi::{wifiScanReceipt, windowsScanReceipt};
    let targets = [
        wifiScanTarget::networkManager {
            nativeOwner: ":999.999".into(),
            nativeDevicePath: "/privateDevice".into(),
        },
        wifiScanTarget::windowsNative {
            nativeInterfaceGuid: "privateGuid".into(),
        },
    ];
    for target in targets {
        for secret in [":999.999", "/privateDevice", "privateGuid"] {
            assert!(!format!("{target:?}").contains(secret));
        }
    }
    let receipt = wifiScanReceipt::windowsNative(windowsScanReceipt {
        nativeInterfaceGuid: "privateGuid".into(),
    });
    assert!(!format!("{receipt:?}").contains("privateGuid"));
}
#[cfg(windows)]
#[test]
#[ignore = "explicit active Native Wi-Fi RF scan; OS may prompt for location"]
fn nativeWindowsScanAcknowledgment() {
    use unifinet::system::wifi::{readWifiRadioState, wifiRadioSnapshot, wifiScanReceipt};
    let wifiRadioSnapshot::windowsInterfaces { interfaces } =
        readWifiRadioState(Duration::from_secs(5)).unwrap()
    else {
        panic!("wrong native provider");
    };
    let interface = interfaces
        .first()
        .expect("explicit gate requires native Wi-Fi interface");
    let receipt = requestWifiScan(
        Duration::from_secs(5),
        &wifiScanTarget::windowsNative {
            nativeInterfaceGuid: interface.nativeGuid.clone(),
        },
    )
    .unwrap();
    assert!(matches!(receipt, wifiScanReceipt::windowsNative(_)));
    println!("scan request acknowledged; completion unverified; target identity omitted");
}

#[test]
fn invalidMacosScanCopyLimitsNeverSubmit() {
    for maxRecords in [0, 1025] {
        assert_eq!(
            scanMacosWifiNetworks(Duration::from_secs(1), "en0", maxRecords)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    let target = wifiScanTarget::coreWlan {
        interfaceName: "privateInterface".into(),
    };
    assert!(!format!("{target:?}").contains("privateInterface"));
    assert_eq!(
        requestWifiScan(Duration::ZERO, &target).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}
#[cfg(not(target_os = "macos"))]
#[test]
fn coreWlanScanIsExplicitlyUnsupported() {
    let target = wifiScanTarget::coreWlan {
        interfaceName: "en0".into(),
    };
    assert_eq!(
        requestWifiScan(Duration::from_secs(1), &target)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
    assert_eq!(
        scanMacosWifiNetworks(Duration::from_secs(1), "en0", 1)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}
#[cfg(target_os = "macos")]
fn macosTarget() -> String {
    use unifinet::system::wifi::{readWifiRadioState, wifiRadioSnapshot};
    let wifiRadioSnapshot::macosInterfaces { interfaces } =
        readWifiRadioState(Duration::from_secs(5)).unwrap()
    else {
        panic!("wrong native provider");
    };
    interfaces
        .first()
        .expect("explicit RF gate requires a native Wi-Fi interface")
        .interfaceName
        .clone()
}
#[cfg(target_os = "macos")]
#[test]
#[ignore = "explicit active CoreWLAN RF scan; count-only Rust receipt"]
fn nativeMacosScanReceipt() {
    use unifinet::system::wifi::wifiScanReceipt;
    let wifiScanReceipt::coreWlan(receipt) = requestWifiScan(
        Duration::from_secs(30),
        &wifiScanTarget::coreWlan {
            interfaceName: macosTarget(),
        },
    )
    .unwrap() else {
        panic!("wrong native provider");
    };
    assert!(receipt.returnedNetworkCount <= 4096);
    println!(
        "native scan method returned; networks={}; identities not copied into receipt",
        receipt.returnedNetworkCount
    );
}
#[cfg(target_os = "macos")]
#[test]
#[ignore = "explicit active CoreWLAN RF scan with sensitive bounded result copies"]
fn nativeMacosScanResults() {
    let snapshot = scanMacosWifiNetworks(Duration::from_secs(30), &macosTarget(), 1024).unwrap();
    assert!(snapshot.records.len() <= 1024);
    for record in &snapshot.records {
        assert!(record.ssid.as_ref().is_none_or(|ssid| ssid.len() <= 32));
        assert!(
            record
                .informationElements
                .as_ref()
                .is_none_or(|ies| ies.len() <= 65536)
        );
    }
    println!(
        "nativeNetworks={}; copiedNetworks={}; identities omitted",
        snapshot.receipt.returnedNetworkCount,
        snapshot.records.len()
    );
}

#[cfg(not(windows))]
#[test]
fn windowsScanObservationIsUnsupported() {
    assert_eq!(
        requestWindowsWifiScanAndWait(
            Duration::from_secs(1),
            "01234567-89ab-cdef-0123-456789abcdef"
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::Unsupported
    );
}
#[cfg(windows)]
#[test]
#[ignore = "explicit active Native Wi-Fi RF scan and ACM notification observation"]
fn nativeWindowsScanObservation() {
    use unifinet::system::wifi::{readWifiRadioState, wifiRadioSnapshot};
    let wifiRadioSnapshot::windowsInterfaces { interfaces } =
        readWifiRadioState(Duration::from_secs(5)).unwrap()
    else {
        panic!("wrong provider");
    };
    let target = interfaces
        .first()
        .expect("explicit RF gate requires a native Wi-Fi interface");
    let result =
        requestWindowsWifiScanAndWait(Duration::from_secs(15), &target.nativeGuid).unwrap();
    assert!(
        result.receipt.nativeInterfaceGuid == target.nativeGuid,
        "native scan receipt target mismatch"
    );
    println!(
        "request acknowledged and scan-complete notification observed; identity omitted; causal attribution unverified"
    );
}

#[cfg(feature = "wifiScanAsync")]
#[test]
fn sharedAsyncFacadeValidatesAndRejectsForeignProviders() {
    use unifinet::system::wifi::requestWifiScanAndWait;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let targets = [
                wifiScanTarget::networkManager {
                    nativeOwner: ":1.42".into(),
                    nativeDevicePath: "/devices/wifi".into(),
                },
                wifiScanTarget::windowsNative {
                    nativeInterfaceGuid: "01234567-89ab-cdef-0123-456789abcdef".into(),
                },
                wifiScanTarget::coreWlan {
                    interfaceName: "en0".into(),
                },
            ];
            for target in &targets {
                for timeout in [Duration::ZERO, Duration::MAX] {
                    assert_eq!(
                        requestWifiScanAndWait(timeout, target)
                            .await
                            .unwrap_err()
                            .kind(),
                        io::ErrorKind::InvalidInput
                    );
                }
            }
            for target in &targets {
                let foreign = match target {
                    wifiScanTarget::networkManager { .. } => !cfg!(target_os = "linux"),
                    wifiScanTarget::windowsNative { .. } => !cfg!(windows),
                    wifiScanTarget::coreWlan { .. } => !cfg!(target_os = "macos"),
                    _ => true,
                };
                if foreign {
                    assert_eq!(
                        requestWifiScanAndWait(Duration::from_secs(1), target)
                            .await
                            .unwrap_err()
                            .kind(),
                        io::ErrorKind::Unsupported
                    );
                }
            }
            let oversized = wifiScanTarget::coreWlan {
                interfaceName: "a".repeat(256),
            };
            assert_eq!(
                requestWifiScanAndWait(Duration::from_secs(1), &oversized)
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        });
}

#[cfg(all(
    feature = "wifiScanAsync",
    any(target_os = "linux", windows, target_os = "macos")
))]
#[test]
#[ignore = "explicit active RF request through shared async facade; ordinary-user opt-in"]
fn nativeSharedScanObservation() {
    use unifinet::system::wifi::{requestWifiScanAndWait, wifiScanObservation};
    #[cfg(target_os = "linux")]
    let target = {
        let snapshot =
            unifinet::system::wifi::listNetworkManagerWifiDevices(Duration::from_secs(5), 1024)
                .unwrap();
        let device = snapshot
            .devices
            .first()
            .expect("explicit RF gate requires a native Wi-Fi device");
        wifiScanTarget::networkManager {
            nativeOwner: snapshot.nativeOwner.clone(),
            nativeDevicePath: device.nativeObjectPath.clone(),
        }
    };
    #[cfg(windows)]
    let target = {
        let unifinet::system::wifi::wifiRadioSnapshot::windowsInterfaces { interfaces } =
            unifinet::system::wifi::readWifiRadioState(Duration::from_secs(5)).unwrap()
        else {
            panic!("wrong native provider");
        };
        wifiScanTarget::windowsNative {
            nativeInterfaceGuid: interfaces
                .first()
                .expect("explicit RF gate requires a native Wi-Fi interface")
                .nativeGuid
                .clone(),
        }
    };
    #[cfg(target_os = "macos")]
    let target = wifiScanTarget::coreWlan {
        interfaceName: macosTarget(),
    };
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async{
        let result=requestWifiScanAndWait(Duration::from_secs(30),&target).await.unwrap();
        match result {
            wifiScanObservation::networkManager(observed)=>assert!(observed.observedLastScanBootMs>observed.receipt.previousLastScanBootMs),
            wifiScanObservation::windowsNative(_)=>{},
            wifiScanObservation::coreWlan(receipt)=>assert!(receipt.returnedNetworkCount<=4096),
            _=>panic!("unexpected native scan evidence provider"),
        }
        println!("shared native scan evidence observed; target identities omitted; per-request causality unverified");
    });
}
