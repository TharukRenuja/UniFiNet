//! Native signals and a private bus; no system scan or network settings touched.
#![allow(non_upper_case_globals)]
use super::*;
use crate::{
    platform::linux::scan::observeOn,
    system::wifi::{networkManagerScanObservation, networkManagerScanWaitError},
};
use std::sync::atomic::AtomicI64;
const serviceName: &str = "org.freedesktop.NetworkManager";
const wirelessName: &str = "org.freedesktop.NetworkManager.Device.Wireless";
struct observerFixture {
    mode: u8,
    lastScan: AtomicI64,
    calls: Arc<AtomicUsize>,
    attacker: zbus::Connection,
}
async fn emit(
    connection: &zbus::Connection,
    path: &str,
    interface: &str,
    value: OwnedValue,
    invalidated: bool,
) {
    let changed = if invalidated {
        std::collections::HashMap::new()
    } else {
        std::collections::HashMap::from([("LastScan", value)])
    };
    let invalidated = if invalidated {
        vec!["LastScan"]
    } else {
        vec![]
    };
    connection
        .emit_signal(
            None::<&str>,
            path,
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
            &(interface, changed, invalidated),
        )
        .await
        .unwrap();
}
#[zbus::interface(name = "org.freedesktop.NetworkManager.Device.Wireless")]
impl observerFixture {
    #[zbus(property, name = "LastScan")]
    fn lastScan(&self) -> i64 {
        self.lastScan.load(Ordering::SeqCst)
    }
    #[zbus(name = "RequestScan")]
    async fn requestScan(
        &self,
        options: std::collections::HashMap<String, OwnedValue>,
        #[zbus(signal_emitter)] emitter: zbus::object_server::SignalEmitter<'_>,
    ) -> zbus::fdo::Result<()> {
        assert!(options.is_empty());
        self.calls.fetch_add(1, Ordering::SeqCst);
        let connection = emitter.connection();
        match self.mode {
            0 => {
                emit(
                    connection,
                    "/devices/wifi",
                    wirelessName,
                    100i64.into(),
                    false,
                )
                .await
            }
            1 => {}
            2 => {
                return Err(zbus::fdo::Error::AccessDenied(
                    "privateNetworkIdentity".into(),
                ));
            }
            3 => {
                emit(
                    connection,
                    "/devices/wifi",
                    wirelessName,
                    zbus::zvariant::Str::from("privateNetworkIdentity").into(),
                    false,
                )
                .await
            }
            4 => {
                self.lastScan.store(100, Ordering::SeqCst);
                emit(connection, "/devices/wifi", wirelessName, 0i64.into(), true).await;
            }
            5 => {
                emit(
                    connection,
                    "/devices/wrong",
                    wirelessName,
                    999i64.into(),
                    false,
                )
                .await;
                emit(
                    connection,
                    "/devices/wifi",
                    "org.fixture.Wrong",
                    888i64.into(),
                    false,
                )
                .await;
                emit(
                    connection,
                    "/devices/wifi",
                    wirelessName,
                    100i64.into(),
                    false,
                )
                .await;
            }
            6 => {
                emit(
                    &self.attacker,
                    "/devices/wifi",
                    wirelessName,
                    777i64.into(),
                    false,
                )
                .await
            }
            7 => {
                connection.release_name(serviceName).await.unwrap();
            }
            8 => {
                emit(
                    connection,
                    "/devices/wifi",
                    wirelessName,
                    (-2i64).into(),
                    false,
                )
                .await
            }
            9 => {
                emit(
                    connection,
                    "/devices/wifi",
                    wirelessName,
                    0i64.into(),
                    false,
                )
                .await;
                emit(
                    connection,
                    "/devices/wifi",
                    wirelessName,
                    100i64.into(),
                    false,
                )
                .await;
            }
            10 => {
                emit(
                    connection,
                    "/devices/wifi",
                    wirelessName,
                    zbus::zvariant::Str::from("privateNetworkIdentity".repeat(1000)).into(),
                    false,
                )
                .await
            }
            11 => std::thread::sleep(Duration::from_millis(1500)),
            12 => {}
            13 => {
                for _ in 0..96 {
                    emit(
                        connection,
                        "/devices/wifi",
                        wirelessName,
                        0i64.into(),
                        false,
                    )
                    .await;
                }
                emit(
                    connection,
                    "/devices/wifi",
                    wirelessName,
                    100i64.into(),
                    false,
                )
                .await;
            }
            14 => {
                emit(
                    connection,
                    "/devices/wifi",
                    wirelessName,
                    40i64.into(),
                    false,
                )
                .await;
                emit(
                    connection,
                    "/devices/wifi",
                    wirelessName,
                    100i64.into(),
                    false,
                )
                .await;
            }
            _ => unreachable!(),
        }
        Ok(())
    }
}
fn fixture(bus: &privateBus, mode: u8) -> (Connection, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let attacker = bus.connection(Duration::from_secs(2));
    let connection = Builder::address(bus.address.as_str())
        .unwrap()
        .serve_at(
            "/devices/wifi",
            deviceFixture {
                deviceType: 2,
                name: "mustNotRead".into(),
                state: 0,
                managed: false,
                forbidden: Arc::new(AtomicUsize::new(0)),
            },
        )
        .unwrap()
        .serve_at(
            "/devices/wifi",
            observerFixture {
                mode,
                lastScan: AtomicI64::new(if mode == 12 {
                    -2
                } else if mode == 14 {
                    50
                } else {
                    0
                }),
                calls: calls.clone(),
                attacker: attacker.inner().clone(),
            },
        )
        .unwrap()
        .name(serviceName)
        .unwrap()
        .build()
        .unwrap();
    (connection, calls)
}
async fn observe(
    bus: &privateBus,
    owner: &str,
    timeout: Duration,
) -> io::Result<networkManagerScanObservation> {
    let connection = async {
        let command = zbus::connection::Builder::address(bus.address.as_str())
            .unwrap()
            .method_timeout(Duration::from_secs(2))
            .build()
            .await
            .map_err(io::Error::other)?;
        let signals = zbus::connection::Builder::address(bus.address.as_str())
            .unwrap()
            .method_timeout(Duration::from_secs(2))
            .build()
            .await
            .map_err(io::Error::other)?;
        Ok((command, signals))
    };
    observeOn(connection, Instant::now() + timeout, owner, "/devices/wifi").await
}
fn run(future: impl std::future::Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future);
}
#[test]
fn earlySignalsInvalidationAndMatchFiltersAreObserved() {
    for mode in [0, 4, 5, 9, 13, 14] {
        let bus = privateBus::new();
        let (service, calls) = fixture(&bus, mode);
        let owner = service.unique_name().unwrap().to_string();
        run(async {
            let result = observe(&bus, &owner, Duration::from_secs(3)).await.unwrap();
            assert_eq!(
                result.receipt.previousLastScanBootMs,
                if mode == 14 { 50 } else { 0 }
            );
            assert_eq!(result.observedLastScanBootMs, 100);
            assert_eq!(result.receipt.nativeOwner, owner);
            assert!(!format!("{result:?}").contains("/devices/wifi"));
        });
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
#[test]
fn ownerLossDenialMalformedAndInvalidSignalsFailPrivately() {
    for mode in [2, 3, 7, 8, 10] {
        let bus = privateBus::new();
        let (service, calls) = fixture(&bus, mode);
        let owner = service.unique_name().unwrap().to_string();
        run(async {
            let error = observe(&bus, &owner, Duration::from_secs(3))
                .await
                .unwrap_err();
            let detail = error
                .get_ref()
                .unwrap()
                .downcast_ref::<networkManagerScanWaitError>()
                .unwrap();
            assert!(detail.submissionAttempted);
            assert_eq!(detail.receipt.is_some(), mode != 2);
            if mode == 7 {
                assert_eq!(error.kind(), io::ErrorKind::NotConnected);
            }
            if mode == 2 {
                assert_eq!(
                    detail.cause.nativeErrorName.as_deref(),
                    Some("org.freedesktop.DBus.Error.AccessDenied")
                );
            }
            assert!(!format!("{error:?}").contains("privateNetworkIdentity"));
        });
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
#[test]
fn noChangeForgedSenderAndLateAcknowledgmentStayIndeterminate() {
    for mode in [1, 6, 11] {
        let bus = privateBus::new();
        let (service, calls) = fixture(&bus, mode);
        let owner = service.unique_name().unwrap().to_string();
        run(async {
            let error = observe(&bus, &owner, Duration::from_millis(600))
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            let detail = error
                .get_ref()
                .unwrap()
                .downcast_ref::<networkManagerScanWaitError>()
                .unwrap();
            assert!(detail.submissionAttempted);
            assert_eq!(detail.receipt.is_some(), mode != 11);
        });
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
#[test]
fn cancellationDropsPrivateSubscriberAndNeverRetries() {
    let bus = privateBus::new();
    let (service, calls) = fixture(&bus, 1);
    let owner = service.unique_name().unwrap().to_string();
    let monitor = bus.connection(Duration::from_secs(3));
    let proxy = DBusProxy::new(&monitor).unwrap();
    let baseline = proxy.list_names().unwrap().len();
    run(async {
        assert!(
            tokio::time::timeout(
                Duration::from_millis(600),
                observe(&bus, &owner, Duration::from_secs(5))
            )
            .await
            .is_err()
        );
    });
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let until = Instant::now() + Duration::from_secs(3);
    while proxy.list_names().unwrap().len() != baseline {
        assert!(Instant::now() < until, "subscriber connection leaked");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn setupMismatchAndInvalidBaselineNeverSubmit() {
    for mode in [0, 12] {
        let bus = privateBus::new();
        let (service, calls) = fixture(&bus, mode);
        let owner = if mode == 0 {
            ":999.999".to_owned()
        } else {
            service.unique_name().unwrap().to_string()
        };
        run(async {
            let error = observe(&bus, &owner, Duration::from_secs(3))
                .await
                .unwrap_err();
            let detail = error
                .get_ref()
                .unwrap()
                .downcast_ref::<networkManagerScanWaitError>()
                .unwrap();
            assert!(!detail.submissionAttempted);
            assert!(detail.receipt.is_none());
        });
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn separateBusLifetimesCannotBeJoined() {
    let bus = privateBus::new();
    let other = privateBus::new();
    let (service, calls) = fixture(&bus, 0);
    let owner = service.unique_name().unwrap().to_string();
    run(async {
        let connections = async {
            let command = zbus::connection::Builder::address(bus.address.as_str())
                .unwrap()
                .build()
                .await
                .map_err(io::Error::other)?;
            let signals = zbus::connection::Builder::address(other.address.as_str())
                .unwrap()
                .build()
                .await
                .map_err(io::Error::other)?;
            Ok((command, signals))
        };
        let error = observeOn(
            connections,
            Instant::now() + Duration::from_secs(3),
            &owner,
            "/devices/wifi",
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotConnected);
        assert!(
            !error
                .get_ref()
                .unwrap()
                .downcast_ref::<networkManagerScanWaitError>()
                .unwrap()
                .submissionAttempted
        );
    });
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
