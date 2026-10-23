//! Private-bus fixtures are included as Linux unit tests, not installed services.
#![allow(non_snake_case, non_camel_case_types)]
use super::*;
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

struct privateBus {
    child: Child,
    folder: PathBuf,
    address: String,
}
impl privateBus {
    fn new() -> Self {
        let folder = std::env::temp_dir().join(format!(
            "unifinetWifi{}{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&folder).unwrap();
        let address = format!("unix:path={}/bus", folder.display());
        let child = match Command::new("dbus-daemon")
            .args([
                "--session",
                "--nofork",
                "--nopidfile",
                "--address",
                &address,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
        {
            Ok(child) => child,
            Err(error) => {
                fs::remove_dir(&folder).unwrap();
                panic!("private dbus-daemon required: {error}");
            }
        };
        let mut bus = Self {
            child,
            folder,
            address,
        };
        let deadline = Instant::now() + Duration::from_secs(3);
        // bind creates the path before listen; wait for an accepting socket.
        while std::os::unix::net::UnixStream::connect(bus.folder.join("bus")).is_err() {
            assert!(
                bus.child.try_wait().unwrap().is_none(),
                "private bus exited"
            );
            assert!(Instant::now() < deadline, "private bus startup expired");
            std::thread::sleep(Duration::from_millis(5));
        }
        bus
    }
    fn connection(&self, timeout: Duration) -> Connection {
        Builder::address(self.address.as_str())
            .unwrap()
            .method_timeout(timeout)
            .build()
            .unwrap()
    }
    fn reader(&self, timeout: Duration) -> reader {
        reader::new(self.connection(timeout), Instant::now() + timeout).unwrap()
    }
}
impl Drop for privateBus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.folder);
    }
}

struct managerFixture {
    software: bool,
    hardware: bool,
    calls: Arc<AtomicUsize>,
    denied: bool,
    delay: Duration,
    paths: Vec<OwnedObjectPath>,
}
#[zbus::interface(name = "org.freedesktop.NetworkManager")]
impl managerFixture {
    #[zbus(name = "GetDevices")]
    fn getDevices(&self) -> Vec<OwnedObjectPath> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.paths.clone()
    }

    #[zbus(property, name = "WirelessEnabled")]
    fn wirelessEnabled(&self) -> zbus::fdo::Result<bool> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(self.delay);
        if self.denied {
            return Err(zbus::fdo::Error::AccessDenied("synthetic denial".into()));
        }
        Ok(self.software)
    }
    #[zbus(property, name = "WirelessHardwareEnabled")]
    fn wirelessHardwareEnabled(&self) -> bool {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.hardware
    }
}
fn manager(
    bus: &privateBus,
    software: bool,
    hardware: bool,
    denied: bool,
    delay: Duration,
) -> (Connection, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let connection = Builder::address(bus.address.as_str())
        .unwrap()
        .serve_at(
            "/org/freedesktop/NetworkManager",
            managerFixture {
                software,
                hardware,
                calls: calls.clone(),
                denied,
                delay,
                paths: vec![],
            },
        )
        .unwrap()
        .name("org.freedesktop.NetworkManager")
        .unwrap()
        .build()
        .unwrap();
    (connection, calls)
}
fn nativeErrorIs(error: &io::Error, expected: &str) -> bool {
    if let Some(native) = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<zbus::fdo::Error>())
    {
        return zbus::DBusError::name(native).as_str() == expected;
    }
    matches!(error.get_ref().and_then(|source| source.downcast_ref::<zbus::Error>()),
        Some(zbus::Error::MethodError(name, _, _)) if name.as_str() == expected)
}

#[test]
fn existingOwnerIsPinnedAcrossReplacementAndLoss() {
    let bus = privateBus::new();
    let connection = bus.connection(Duration::from_secs(1));
    let absent = reader::new(connection, Instant::now() + Duration::from_secs(1))
        .err()
        .unwrap();
    assert!(
        nativeErrorIs(&absent, "org.freedesktop.DBus.Error.NameHasNoOwner"),
        "{absent:?}"
    );
    let (original, originalCalls) = manager(&bus, true, false, false, Duration::ZERO);
    let mut pinned = bus.reader(Duration::from_secs(3));
    assert!(
        original
            .release_name("org.freedesktop.NetworkManager")
            .unwrap()
    );
    let (replacement, replacementCalls) = manager(&bus, false, true, false, Duration::ZERO);
    let state = pinned.radio().unwrap();
    assert!(state.softwareEnabled);
    assert!(!state.hardwareEnabled);
    assert_eq!(originalCalls.load(Ordering::SeqCst), 2);
    assert_eq!(replacementCalls.load(Ordering::SeqCst), 0);
    original.close().unwrap();
    assert!(pinned.radio().is_err());
    assert_eq!(replacementCalls.load(Ordering::SeqCst), 0);
    drop(replacement);
}
#[test]
fn nativeDenialAndCooperativeDeadlineRemainErrors() {
    let bus = privateBus::new();
    let (service, _) = manager(&bus, true, true, true, Duration::ZERO);
    let error = bus.reader(Duration::from_secs(2)).radio().unwrap_err();
    assert!(
        nativeErrorIs(&error, "org.freedesktop.DBus.Error.AccessDenied"),
        "{error:?}"
    );
    service.close().unwrap();
    let (service, calls) = manager(&bus, true, true, false, Duration::from_millis(150));
    let mut client = bus.reader(Duration::from_secs(2));
    client.deadline = Instant::now();
    assert_eq!(client.radio().unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let mut client = bus.reader(Duration::from_millis(50));
    assert_eq!(client.radio().unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    drop(service);
}

struct wrongTypeFixture;
#[zbus::interface(name = "org.freedesktop.NetworkManager")]
impl wrongTypeFixture {
    #[zbus(property, name = "WirelessEnabled")]
    fn wirelessEnabled(&self) -> u32 {
        1
    }
    #[zbus(property, name = "WirelessHardwareEnabled")]
    fn wirelessHardwareEnabled(&self) -> bool {
        true
    }
}
struct oversizedFixture;
#[zbus::interface(name = "org.freedesktop.NetworkManager")]
impl oversizedFixture {
    #[zbus(property, name = "WirelessEnabled")]
    fn wirelessEnabled(&self) -> String {
        "x".repeat(5000)
    }
    #[zbus(property, name = "WirelessHardwareEnabled")]
    fn wirelessHardwareEnabled(&self) -> bool {
        true
    }
}
struct oversizedErrorFixture;
#[zbus::interface(name = "org.freedesktop.NetworkManager")]
impl oversizedErrorFixture {
    #[zbus(property, name = "WirelessEnabled")]
    fn wirelessEnabled(&self) -> zbus::fdo::Result<bool> {
        Err(zbus::fdo::Error::AccessDenied("x".repeat(5000)))
    }
}
#[test]
fn malformedNativeRepliesAndBudgetsAreRejected() {
    let bus = privateBus::new();
    let service = Builder::address(bus.address.as_str())
        .unwrap()
        .serve_at("/org/freedesktop/NetworkManager", wrongTypeFixture)
        .unwrap()
        .name("org.freedesktop.NetworkManager")
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(
        bus.reader(Duration::from_secs(2))
            .radio()
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    service.close().unwrap();
    let service = Builder::address(bus.address.as_str())
        .unwrap()
        .serve_at("/org/freedesktop/NetworkManager", oversizedFixture)
        .unwrap()
        .name("org.freedesktop.NetworkManager")
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(
        bus.reader(Duration::from_secs(2))
            .radio()
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    service.close().unwrap();
    let service = Builder::address(bus.address.as_str())
        .unwrap()
        .serve_at("/org/freedesktop/NetworkManager", oversizedErrorFixture)
        .unwrap()
        .name("org.freedesktop.NetworkManager")
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(
        bus.reader(Duration::from_secs(2))
            .radio()
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    drop(service);
}

struct deviceFixture {
    deviceType: u32,
    name: String,
    state: u32,
    managed: bool,
    forbidden: Arc<AtomicUsize>,
}
#[zbus::interface(name = "org.freedesktop.NetworkManager.Device")]
impl deviceFixture {
    #[zbus(property, name = "DeviceType")]
    fn deviceType(&self) -> u32 {
        self.deviceType
    }
    #[zbus(property, name = "Interface")]
    fn interface(&self) -> &str {
        &self.name
    }
    #[zbus(property, name = "State")]
    fn state(&self) -> u32 {
        self.state
    }
    #[zbus(property, name = "Managed")]
    fn managed(&self) -> bool {
        self.managed
    }
    #[zbus(property, name = "Udi")]
    fn udi(&self) -> &str {
        self.forbidden.fetch_add(1, Ordering::SeqCst);
        "mustNotRead"
    }
}
struct wirelessFixture {
    lastScan: i64,
    forbidden: Arc<AtomicUsize>,
}
#[zbus::interface(name = "org.freedesktop.NetworkManager.Device.Wireless")]
impl wirelessFixture {
    #[zbus(property, name = "Mode")]
    fn mode(&self) -> u32 {
        456
    }
    #[zbus(property, name = "Bitrate")]
    fn bitrate(&self) -> u32 {
        54000
    }
    #[zbus(property, name = "WirelessCapabilities")]
    fn capabilities(&self) -> u32 {
        0x80000000
    }
    #[zbus(property, name = "LastScan")]
    fn lastScan(&self) -> i64 {
        self.lastScan
    }
    #[zbus(property, name = "HwAddress")]
    fn hardwareAddress(&self) -> &str {
        self.forbidden.fetch_add(1, Ordering::SeqCst);
        "mustNotRead"
    }
}
fn inventory(
    bus: &privateBus,
    paths: &[&str],
    lastScan: i64,
) -> (Connection, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let forbidden = Arc::new(AtomicUsize::new(0));
    let calls = Arc::new(AtomicUsize::new(0));
    let service = Builder::address(bus.address.as_str())
        .unwrap()
        .serve_at(
            "/org/freedesktop/NetworkManager",
            managerFixture {
                software: true,
                hardware: true,
                calls: calls.clone(),
                denied: false,
                delay: Duration::ZERO,
                paths: paths
                    .iter()
                    .map(|path| OwnedObjectPath::try_from(*path).unwrap())
                    .collect(),
            },
        )
        .unwrap()
        .serve_at(
            "/devices/ethernet",
            deviceFixture {
                deviceType: 1,
                name: "ignored".into(),
                state: 100,
                managed: true,
                forbidden: forbidden.clone(),
            },
        )
        .unwrap()
        .serve_at(
            "/devices/wifi",
            deviceFixture {
                deviceType: 2,
                name: "wifi\\377".into(),
                state: 987,
                managed: false,
                forbidden: forbidden.clone(),
            },
        )
        .unwrap()
        .serve_at(
            "/devices/wifi",
            wirelessFixture {
                lastScan,
                forbidden: forbidden.clone(),
            },
        )
        .unwrap()
        .serve_at(
            "/devices/second",
            deviceFixture {
                deviceType: 2,
                name: "wifi1".into(),
                state: 30,
                managed: true,
                forbidden: forbidden.clone(),
            },
        )
        .unwrap()
        .serve_at(
            "/devices/second",
            wirelessFixture {
                lastScan: -1,
                forbidden: forbidden.clone(),
            },
        )
        .unwrap()
        .name("org.freedesktop.NetworkManager")
        .unwrap()
        .build()
        .unwrap();
    (service, forbidden, calls)
}
#[test]
fn passiveInventoryRetainsRawMetadataAndExactTruncation() {
    let bus = privateBus::new();
    let (service, forbidden, calls) = inventory(
        &bus,
        &["/devices/wifi", "/devices/second", "/devices/ethernet"],
        1234,
    );
    let mut client = bus.reader(Duration::from_secs(3));
    let snapshot = client.devices(2).unwrap();
    assert!(!snapshot.truncated);
    assert_eq!(
        snapshot.nativeOwner,
        service.unique_name().unwrap().as_str()
    );
    assert_eq!(snapshot.devices.len(), 2);
    assert_eq!(
        snapshot.devices[0],
        networkManagerWifiDevice {
            nativeObjectPath: "/devices/wifi".into(),
            nativeInterfaceName: "wifi\\377".into(),
            nativeState: 987,
            managed: false,
            nativeMode: 456,
            bitrateKbps: 54000,
            nativeCapabilities: 0x80000000,
            lastScanBootMs: 1234,
        }
    );
    assert_eq!(snapshot.devices[1].lastScanBootMs, -1);
    let limited = client.devices(1).unwrap();
    assert!(limited.truncated);
    assert_eq!(limited.devices.len(), 1);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(forbidden.load(Ordering::SeqCst), 0);
}
#[test]
fn invalidInventoryPathsAndDisappearingDevicesFail() {
    let bus = privateBus::new();
    for paths in [
        vec!["/devices/wifi", "/devices/wifi"],
        vec!["/"],
        vec!["/devices/missing"],
    ] {
        let (service, _, _) = inventory(&bus, &paths, 0);
        assert!(bus.reader(Duration::from_secs(2)).devices(2).is_err());
        service.close().unwrap();
    }
    let (service, _, _) = inventory(&bus, &["/devices/wifi"], -2);
    assert_eq!(
        bus.reader(Duration::from_secs(2))
            .devices(2)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    service.close().unwrap();
    let (service, _, _) = inventory(&bus, &[], -1);
    let empty = bus.reader(Duration::from_secs(2)).devices(2).unwrap();
    assert!(empty.devices.is_empty());
    assert!(!empty.truncated);
    drop(service);
}
#[test]
fn pathNameAndAggregateLimits() {
    let path = OwnedObjectPath::try_from("/device").unwrap();
    assert!(validatePaths(&vec![path; 4097]).is_err());
    let path = OwnedObjectPath::try_from(format!("/{}", "x".repeat(1024))).unwrap();
    assert!(validatePaths(&[path]).is_err());
    for name in [
        "".to_owned(),
        "a".repeat(256),
        "bad\nname".into(),
        "bad\0name".into(),
    ] {
        assert!(validateName(&name).is_err());
    }
    assert!(validateName("wifi\\377").is_ok());
    let bus = privateBus::new();
    let (service, _) = manager(&bus, true, false, false, Duration::ZERO);
    let mut client = bus.reader(Duration::from_secs(2));
    client.receivedBytes = 16 * 1024 * 1024;
    assert_eq!(
        client.radio().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    client.receivedBytes = usize::MAX;
    assert_eq!(
        client.radio().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    client.receivedBytes = 0;
    let message = zbus::Message::method_call("/fixture", "Reply")
        .unwrap()
        .build(&vec![0u8; 1024 * 1024])
        .unwrap();
    assert_eq!(
        client.checkReply(&message, 1024 * 1024).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    drop(service);
}

#[path = "access-points.rs"]
mod accessPointChecks;

#[path = "links.rs"]
mod linkChecks;

#[cfg(feature = "wifiScan")]
#[path = "scan.rs"]
mod scanChecks;

#[cfg(feature = "wifiScanAsync")]
#[path = "scan-async.rs"]
mod scanAsyncChecks;
