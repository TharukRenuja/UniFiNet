//! Cached identity fixtures use synthetic network data only.
use super::*;
#[derive(Clone)]
struct accessPointFixture {
    ssid: Vec<u8>,
    bssid: String,
    strength: u8,
    lastSeen: i32,
    bandwidthMode: u8,
    identityReads: Arc<AtomicUsize>,
}
impl accessPointFixture {
    fn new() -> Self {
        Self {
            ssid: b"privateNetwork".to_vec(),
            bssid: "01:23:45:67:89:ab".into(),
            strength: 75,
            lastSeen: 1234,
            bandwidthMode: 0,
            identityReads: Arc::new(AtomicUsize::new(0)),
        }
    }
}
#[zbus::interface(name = "org.freedesktop.NetworkManager.AccessPoint")]
impl accessPointFixture {
    #[zbus(property, name = "Ssid")]
    fn ssid(&self) -> Vec<u8> {
        self.identityReads.fetch_add(1, Ordering::SeqCst);
        self.ssid.clone()
    }
    #[zbus(property, name = "HwAddress")]
    fn bssid(&self) -> &str {
        &self.bssid
    }
    #[zbus(property, name = "Strength")]
    fn strength(&self) -> u8 {
        self.strength
    }
    #[zbus(property, name = "LastSeen")]
    fn lastSeen(&self) -> i32 {
        self.lastSeen
    }
    #[zbus(property, name = "Frequency")]
    fn frequency(&self) -> u32 {
        0
    }
    #[zbus(property, name = "MaxBitrate")]
    fn maxBitrate(&self) -> u32 {
        6_000_000
    }
    #[zbus(property, name = "Bandwidth")]
    fn bandwidth(&self) -> zbus::fdo::Result<u32> {
        match self.bandwidthMode {
            0 => Ok(320),
            1 => Err(zbus::fdo::Error::UnknownProperty(
                "synthetic old provider".into(),
            )),
            2 => Err(zbus::fdo::Error::AccessDenied(
                "privateNetwork 01:23:45:67:89:ab".into(),
            )),
            _ => Err(zbus::fdo::Error::UnknownProperty(
                "privateNetwork".repeat(400),
            )),
        }
    }
    #[zbus(property, name = "Mode")]
    fn mode(&self) -> u32 {
        12345
    }
    #[zbus(property, name = "Flags")]
    fn flags(&self) -> u32 {
        0x80000000
    }
    #[zbus(property, name = "WpaFlags")]
    fn wpaFlags(&self) -> u32 {
        0x40000000
    }
    #[zbus(property, name = "RsnFlags")]
    fn rsnFlags(&self) -> u32 {
        0x20000000
    }
}
struct cacheWireless {
    paths: Vec<OwnedObjectPath>,
    calls: Arc<AtomicUsize>,
    forbidden: Arc<AtomicUsize>,
}
#[zbus::interface(name = "org.freedesktop.NetworkManager.Device.Wireless")]
impl cacheWireless {
    #[zbus(name = "GetAllAccessPoints")]
    fn getAllAccessPoints(&self) -> Vec<OwnedObjectPath> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.paths.clone()
    }
    #[zbus(name = "RequestScan")]
    fn requestScan(&self, options: std::collections::HashMap<String, OwnedValue>) {
        drop(options);
        self.forbidden.fetch_add(1, Ordering::SeqCst);
    }
    #[zbus(name = "GetAccessPoints")]
    fn deprecatedAccessPoints(&self) -> Vec<OwnedObjectPath> {
        self.forbidden.fetch_add(1, Ordering::SeqCst);
        vec![]
    }
}
fn cacheService(
    bus: &privateBus,
    first: Vec<accessPointFixture>,
    second: Vec<accessPointFixture>,
) -> (Connection, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let forbidden = Arc::new(AtomicUsize::new(0));
    let calls = Arc::new(AtomicUsize::new(0));
    let mut builder = Builder::address(bus.address.as_str())
        .unwrap()
        .serve_at(
            "/org/freedesktop/NetworkManager",
            managerFixture {
                software: true,
                hardware: true,
                calls: Arc::new(AtomicUsize::new(0)),
                denied: false,
                delay: Duration::ZERO,
                paths: ["/devices/wifi", "/devices/second", "/devices/ethernet"]
                    .into_iter()
                    .map(|path| OwnedObjectPath::try_from(path).unwrap())
                    .collect(),
            },
        )
        .unwrap()
        .serve_at(
            "/devices/ethernet",
            deviceFixture {
                deviceType: 1,
                name: "unused".into(),
                state: 0,
                managed: true,
                forbidden: forbidden.clone(),
            },
        )
        .unwrap();
    for (devicePath, records) in [("/devices/wifi", first), ("/devices/second", second)] {
        let mut paths = Vec::new();
        for (index, record) in records.into_iter().enumerate() {
            let path =
                OwnedObjectPath::try_from(format!("{devicePath}/privatePath{index}")).unwrap();
            builder = builder.serve_at(path.clone(), record).unwrap();
            paths.push(path);
        }
        builder = builder
            .serve_at(
                devicePath,
                deviceFixture {
                    deviceType: 2,
                    name: "unused".into(),
                    state: 0,
                    managed: false,
                    forbidden: forbidden.clone(),
                },
            )
            .unwrap()
            .serve_at(
                devicePath,
                cacheWireless {
                    paths,
                    calls: calls.clone(),
                    forbidden: forbidden.clone(),
                },
            )
            .unwrap();
    }
    let service = builder
        .name("org.freedesktop.NetworkManager")
        .unwrap()
        .build()
        .unwrap();
    (service, forbidden, calls)
}
#[test]
fn cachedNetworksKeepRawBytesScopeAndUnknownFlags() {
    let bus = privateBus::new();
    let mut raw = accessPointFixture::new();
    raw.ssid = vec![255, 0, 65];
    raw.ssid.resize(32, 65);
    raw.lastSeen = -1;
    raw.bandwidthMode = 1;
    raw.bssid = String::new();
    let (service, forbidden, calls) = cacheService(
        &bus,
        vec![accessPointFixture::new(), raw],
        vec![accessPointFixture::new()],
    );
    let snapshot = bus.reader(Duration::from_secs(3)).accessPoints(3).unwrap();
    assert_eq!(snapshot.records.len(), 3);
    assert!(!snapshot.truncated);
    assert_eq!(
        snapshot.nativeOwner,
        service.unique_name().unwrap().as_str()
    );
    let first = &snapshot.records[0];
    assert_eq!(first.ssid, b"privateNetwork");
    assert_eq!(first.bssid, Some([1, 35, 69, 103, 137, 171]));
    assert_eq!(first.nativeDevicePath, "/devices/wifi");
    assert_eq!(snapshot.records[2].nativeDevicePath, "/devices/second");
    assert_eq!(first.nativeMode, 12345);
    assert_eq!(
        (
            first.nativeFlags,
            first.nativeWpaFlags,
            first.nativeRsnFlags
        ),
        (0x80000000, 0x40000000, 0x20000000)
    );
    assert_eq!(
        (first.frequencyMhz, first.maxBitrateKbps, first.bandwidthMhz),
        (0, 6_000_000, Some(320))
    );
    assert_eq!(first.signalQualityPercent, 75);
    assert_eq!(&snapshot.records[1].ssid[..3], &[255, 0, 65]);
    assert_eq!(snapshot.records[1].ssid.len(), 32);
    assert_eq!(snapshot.records[1].bssid, None);
    assert_eq!(snapshot.records[1].lastSeenBootSeconds, -1);
    assert_eq!(snapshot.records[1].bandwidthMhz, None);
    let debug = format!("{snapshot:?} {first:?}");
    for private in ["privateNetwork", "01:23:45:67:89:ab", "privatePath"] {
        assert!(!debug.contains(private));
    }
    assert_eq!(forbidden.load(Ordering::SeqCst), 0);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}
#[test]
fn cachedOutputLimitDoesNotFetchExtraIdentityOrMislabelEmptyCaches() {
    let bus = privateBus::new();
    let mut invalid = accessPointFixture::new();
    invalid.ssid = vec![1; 33];
    let identityReads = invalid.identityReads.clone();
    let (service, forbidden, _) =
        cacheService(&bus, vec![accessPointFixture::new(), invalid], vec![]);
    let limited = bus.reader(Duration::from_secs(3)).accessPoints(1).unwrap();
    assert!(limited.truncated);
    assert_eq!(limited.records.len(), 1);
    assert_eq!(identityReads.load(Ordering::SeqCst), 0);
    assert_eq!(forbidden.load(Ordering::SeqCst), 0);
    service.close().unwrap();
    let mut unknownName = accessPointFixture::new();
    unknownName.ssid.clear();
    let (service, _, _) = cacheService(&bus, vec![unknownName], vec![]);
    assert!(
        bus.reader(Duration::from_secs(3))
            .accessPoints(1)
            .unwrap()
            .records[0]
            .ssid
            .is_empty()
    );
    assert!(
        !bus.reader(Duration::from_secs(3))
            .accessPoints(1)
            .unwrap()
            .truncated
    );
    service.close().unwrap();
    let (service, _, _) = cacheService(&bus, vec![], vec![]);
    let empty = bus.reader(Duration::from_secs(3)).accessPoints(1).unwrap();
    assert!(empty.records.is_empty());
    assert!(!empty.truncated);
    drop(service);
}
#[test]
fn malformedCachedValuesAndPrivacyFailuresAreErrors() {
    let bus = privateBus::new();
    for field in 0..5 {
        let mut record = accessPointFixture::new();
        match field {
            0 => record.ssid = vec![0; 33],
            1 => record.bssid = "bad".into(),
            2 => record.strength = 101,
            3 => record.lastSeen = -2,
            _ => record.bandwidthMode = 3,
        }
        let (service, _, _) = cacheService(&bus, vec![record], vec![]);
        let error = cachedError(
            bus.reader(Duration::from_secs(3))
                .accessPoints(2)
                .unwrap_err(),
        );
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(!format!("{error:?}").contains("privateNetwork"));
        service.close().unwrap();
    }
    let mut record = accessPointFixture::new();
    record.bandwidthMode = 2;
    let (service, _, _) = cacheService(&bus, vec![record], vec![]);
    let error = cachedError(
        bus.reader(Duration::from_secs(3))
            .accessPoints(2)
            .unwrap_err(),
    );
    let detail = error
        .get_ref()
        .unwrap()
        .downcast_ref::<networkManagerQueryError>()
        .unwrap();
    assert_eq!(
        detail.nativeErrorName.as_deref(),
        Some("org.freedesktop.DBus.Error.AccessDenied")
    );
    assert_eq!(detail.nativeOsError, None);
    assert!(!format!("{error:?}").contains("privateNetwork"));
    assert!(!format!("{error:?}").contains("01:23:45:67:89:ab"));
    assert!(!error.to_string().contains("privateNetwork"));
    drop(service);
}
#[test]
fn cachedErrorNamesAndOsCodesSurviveWithoutPrivateMessages() {
    for (error, name, code) in [
        (
            io::Error::other(zbus::fdo::Error::NameHasNoOwner("privateNetwork".into())),
            Some("org.freedesktop.DBus.Error.NameHasNoOwner"),
            None,
        ),
        (
            io::Error::other(zbus::Error::InputOutput(Arc::new(
                io::Error::from_raw_os_error(111),
            ))),
            None,
            Some(111),
        ),
        (
            io::Error::other(zbus::Error::Failure("privateNetwork".into())),
            None,
            None,
        ),
        (io::Error::from_raw_os_error(13), None, Some(13)),
    ] {
        let kind = error.kind();
        let sanitized = cachedError(error);
        assert_eq!(sanitized.kind(), kind);
        let detail = sanitized
            .get_ref()
            .unwrap()
            .downcast_ref::<networkManagerQueryError>()
            .unwrap();
        assert_eq!(detail.nativeErrorName.as_deref(), name);
        assert_eq!(detail.nativeOsError, code);
        assert!(!format!("{sanitized:?}").contains("privateNetwork"));
    }
    for value in ["", "00:00:00:00:00:00", "ab:Cd:EF:01:23:45"] {
        assert!(decodeBssid(value).is_ok());
    }
    for value in [
        "0:00:00:00:00:00",
        "01-23-45-67-89-ab",
        "01:23:45:67:89:xx",
        "gg:23:45:67:89:ab",
        "01:23:45:67:89:ab:cd",
        " 01:23:45:67:89:ab",
    ] {
        assert!(decodeBssid(value).is_err());
    }
    assert_eq!(decodeBssid("00:00:00:00:00:00").unwrap(), Some([0; 6]));
}
