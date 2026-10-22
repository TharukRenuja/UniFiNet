//! No host scan: all calls target a synthetic service on a private bus.
use super::*;
use crate::system::wifi::networkManagerScanError;
struct scanFixture {
    denied: bool,
    delay: Duration,
    lastScan: i64,
    calls: Arc<AtomicUsize>,
    completed: Arc<AtomicUsize>,
}
#[zbus::interface(name = "org.freedesktop.NetworkManager.Device.Wireless")]
impl scanFixture {
    #[zbus(property, name = "LastScan")]
    fn lastScan(&self) -> i64 {
        self.lastScan
    }
    #[zbus(name = "RequestScan")]
    fn requestScan(
        &self,
        options: std::collections::HashMap<String, OwnedValue>,
    ) -> zbus::fdo::Result<()> {
        assert!(options.is_empty(), "no directed SSID options");
        self.calls.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(self.delay);
        self.completed.fetch_add(1, Ordering::SeqCst);
        if self.denied {
            Err(zbus::fdo::Error::AccessDenied(
                "privateNetworkIdentity".into(),
            ))
        } else {
            Ok(())
        }
    }
}
fn service(
    bus: &privateBus,
    deviceType: u32,
    denied: bool,
    delay: Duration,
    lastScan: i64,
) -> (Connection, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));
    let connection = Builder::address(bus.address.as_str())
        .unwrap()
        .serve_at(
            "/devices/wifi",
            deviceFixture {
                deviceType,
                name: "mustNotRead".into(),
                state: 0,
                managed: false,
                forbidden: Arc::new(AtomicUsize::new(0)),
            },
        )
        .unwrap()
        .serve_at(
            "/devices/wifi",
            scanFixture {
                denied,
                delay,
                lastScan,
                calls: calls.clone(),
                completed: completed.clone(),
            },
        )
        .unwrap()
        .name("org.freedesktop.NetworkManager")
        .unwrap()
        .build()
        .unwrap();
    (connection, calls, completed)
}
fn submit(
    client: &mut reader,
    owner: &str,
) -> io::Result<crate::system::wifi::networkManagerScanReceipt> {
    let mut attempted = false;
    client
        .requestScan(owner, "/devices/wifi", &mut attempted)
        .map_err(|error| scanFailure(error, attempted))
}
#[test]
fn acknowledgmentDoesNotMeanCompletionAndIsSubmittedOnce() {
    let bus = privateBus::new();
    let (_service, calls, _) = service(&bus, 2, false, Duration::ZERO, -1);
    let mut client = bus.reader(Duration::from_secs(3));
    let owner = client.owner.to_string();
    let receipt = submit(&mut client, &owner).unwrap();
    assert_eq!(receipt.nativeOwner, owner);
    assert_eq!(receipt.nativeDevicePath, "/devices/wifi");
    assert_eq!(receipt.previousLastScanBootMs, -1);
    assert_eq!(
        client
            .typed::<i64>(
                "/devices/wifi",
                "org.freedesktop.NetworkManager.Device.Wireless",
                "LastScan"
            )
            .unwrap(),
        -1
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(!format!("{receipt:?}").contains("/devices/wifi"));
}
#[test]
fn badTargetOwnerTypeAndTimestampNeverSubmit() {
    for (deviceType, timestamp) in [(1, -1), (2, -2)] {
        let bus = privateBus::new();
        let (_service, calls, _) = service(&bus, deviceType, false, Duration::ZERO, timestamp);
        let mut client = bus.reader(Duration::from_secs(3));
        let owner = client.owner.to_string();
        let error = submit(&mut client, &owner).unwrap_err();
        assert!(
            !error
                .get_ref()
                .unwrap()
                .downcast_ref::<networkManagerScanError>()
                .unwrap()
                .submissionAttempted
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
    let bus = privateBus::new();
    let (original, originalCalls, _) = service(&bus, 2, false, Duration::ZERO, 500);
    let mut pinned = bus.reader(Duration::from_secs(3));
    assert_eq!(
        submit(&mut pinned, ":999.999").unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    original
        .release_name("org.freedesktop.NetworkManager")
        .unwrap();
    let (_replacement, replacementCalls, _) = service(&bus, 2, false, Duration::ZERO, 999);
    let owner = pinned.owner.to_string();
    let receipt = submit(&mut pinned, &owner).unwrap();
    assert_eq!(receipt.previousLastScanBootMs, 500);
    assert_eq!(originalCalls.load(Ordering::SeqCst), 1);
    assert_eq!(replacementCalls.load(Ordering::SeqCst), 0);
    original.close().unwrap();
    assert!(submit(&mut pinned, &owner).is_err());
    assert_eq!(replacementCalls.load(Ordering::SeqCst), 0);
}
#[test]
fn denialIsSanitizedAndLateAcknowledgmentDoesNotRetractSubmission() {
    let bus = privateBus::new();
    let (service, calls, _) = service(&bus, 2, true, Duration::ZERO, 0);
    let mut client = bus.reader(Duration::from_secs(3));
    let owner = client.owner.to_string();
    let error = submit(&mut client, &owner).unwrap_err();
    let detail = error
        .get_ref()
        .unwrap()
        .downcast_ref::<networkManagerScanError>()
        .unwrap();
    assert!(detail.submissionAttempted);
    assert_eq!(
        detail.cause.nativeErrorName.as_deref(),
        Some("org.freedesktop.DBus.Error.AccessDenied")
    );
    assert!(!format!("{error:?}").contains("privateNetworkIdentity"));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    service.close().unwrap();
    let (_service, calls, completed) =
        self::service(&bus, 2, false, Duration::from_millis(150), -1);
    let mut client = bus.reader(Duration::from_millis(50));
    let owner = client.owner.to_string();
    let error = submit(&mut client, &owner).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(
        error
            .get_ref()
            .unwrap()
            .downcast_ref::<networkManagerScanError>()
            .unwrap()
            .submissionAttempted
    );
    let until = Instant::now() + Duration::from_secs(2);
    while completed.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    client.deadline = Instant::now();
    let error = submit(&mut client, &owner).unwrap_err();
    assert!(
        !error
            .get_ref()
            .unwrap()
            .downcast_ref::<networkManagerScanError>()
            .unwrap()
            .submissionAttempted
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

struct malformedScanFixture;
#[zbus::interface(name = "org.freedesktop.NetworkManager.Device.Wireless")]
impl malformedScanFixture {
    #[zbus(property, name = "LastScan")]
    fn lastScan(&self) -> i64 {
        -1
    }
    #[zbus(name = "RequestScan")]
    fn requestScan(&self, options: std::collections::HashMap<String, OwnedValue>) -> u32 {
        assert!(options.is_empty());
        0
    }
}
#[test]
fn malformedAcknowledgmentIsNotSuccess() {
    let bus = privateBus::new();
    let (service, _, _) = service(&bus, 2, false, Duration::ZERO, -1);
    service
        .object_server()
        .remove::<scanFixture, _>("/devices/wifi")
        .unwrap();
    service
        .object_server()
        .at("/devices/wifi", malformedScanFixture)
        .unwrap();
    let mut client = bus.reader(Duration::from_secs(3));
    let owner = client.owner.to_string();
    let error = submit(&mut client, &owner).unwrap_err();
    assert!(
        error
            .get_ref()
            .unwrap()
            .downcast_ref::<networkManagerScanError>()
            .unwrap()
            .submissionAttempted
    );
}
