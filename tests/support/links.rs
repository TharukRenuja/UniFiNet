//! Synthetic current-link properties on a private bus; no host settings.
use super::*;
struct linkFixture {
    active: String,
    mode: u32,
    denied: bool,
    calls: Arc<AtomicUsize>,
}
#[zbus::interface(name = "org.freedesktop.NetworkManager.Device.Wireless")]
impl linkFixture {
    #[zbus(property, name = "ActiveAccessPoint")]
    fn activeAccessPoint(&self) -> zbus::fdo::Result<OwnedObjectPath> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.denied {
            return Err(zbus::fdo::Error::AccessDenied(
                "privateNetworkIdentity".into(),
            ));
        }
        Ok(OwnedObjectPath::try_from(self.active.as_str()).unwrap())
    }
    #[zbus(property, name = "Mode")]
    fn mode(&self) -> u32 {
        self.mode
    }
    #[zbus(property, name = "Bitrate")]
    fn bitrate(&self) -> u32 {
        600_000
    }
}
fn service(bus: &privateBus, active: &str, denied: bool) -> (Connection, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let forbidden = Arc::new(AtomicUsize::new(0));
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
        .unwrap();
    for (path, deviceType) in [
        ("/devices/wifi", 2),
        ("/devices/second", 2),
        ("/devices/ethernet", 1),
    ] {
        builder = builder
            .serve_at(
                path,
                deviceFixture {
                    deviceType,
                    name: "privateInterface".into(),
                    state: 999,
                    managed: false,
                    forbidden: forbidden.clone(),
                },
            )
            .unwrap();
        if deviceType == 2 {
            builder = builder
                .serve_at(
                    path,
                    linkFixture {
                        active: active.into(),
                        mode: 12345,
                        denied,
                        calls: calls.clone(),
                    },
                )
                .unwrap();
        }
    }
    (
        builder
            .name("org.freedesktop.NetworkManager")
            .unwrap()
            .build()
            .unwrap(),
        calls,
    )
}
#[test]
fn rootAndActiveReferencesPreserveNativeMeaningAndRedactIdentity() {
    for active in ["/", "/privateNetworkIdentity/ap"] {
        let bus = privateBus::new();
        let (_service, calls) = service(&bus, active, false);
        let snapshot = bus.reader(Duration::from_secs(3)).links(2).unwrap();
        assert_eq!(snapshot.links.len(), 2);
        assert!(!snapshot.truncated);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        for link in &snapshot.links {
            assert_eq!(link.nativeInterfaceName, "privateInterface");
            assert_eq!(link.nativeState, 999);
            assert_eq!(link.nativeMode, 12345);
            assert_eq!(link.bitrateKbps, 600_000);
            assert_eq!(
                link.activeAccessPointPath.as_deref(),
                (active != "/").then_some(active)
            );
            let debug = format!("{link:?}");
            assert!(!debug.contains("privateInterface"));
            assert!(!debug.contains("privateNetworkIdentity"));
            assert!(!debug.contains("/devices/"));
        }
        let debug = format!("{snapshot:?}");
        assert!(!debug.contains("privateInterface"));
        assert!(!debug.contains("privateNetworkIdentity"));
        let limited = bus.reader(Duration::from_secs(3)).links(1).unwrap();
        assert_eq!(limited.links.len(), 1);
        assert!(limited.truncated);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }
}
#[test]
fn sensitiveLinkErrorsAndBoundsFailWithoutPrivateDetails() {
    for (active, denied, kind) in [
        (
            "/privateNetworkIdentity/ap".to_owned(),
            true,
            io::ErrorKind::Other,
        ),
        (
            format!("/{}", "x".repeat(1024)),
            false,
            io::ErrorKind::InvalidData,
        ),
    ] {
        let bus = privateBus::new();
        let (_service, _) = service(&bus, &active, denied);
        let error = bus
            .reader(Duration::from_secs(3))
            .links(1)
            .map_err(cachedError)
            .unwrap_err();
        assert_eq!(error.kind(), kind);
        assert!(!format!("{error:?}").contains("privateNetworkIdentity"));
        if denied {
            let detail = error
                .get_ref()
                .unwrap()
                .downcast_ref::<networkManagerQueryError>()
                .unwrap();
            assert_eq!(
                detail.nativeErrorName.as_deref(),
                Some("org.freedesktop.DBus.Error.AccessDenied")
            );
        }
    }
    let bus = privateBus::new();
    let (_service, calls) = service(&bus, "/", false);
    let mut reader = bus.reader(Duration::from_secs(3));
    reader.deadline = Instant::now();
    assert_eq!(reader.links(1).unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

struct wrongLinkFixture;
#[zbus::interface(name = "org.freedesktop.NetworkManager.Device.Wireless")]
impl wrongLinkFixture {
    #[zbus(property, name = "ActiveAccessPoint")]
    fn activeAccessPoint(&self) -> &str {
        "/looksLikeAPathButIsAString"
    }
}
#[test]
fn wrongNativePathTypeAndPinnedPeerLossAreErrors() {
    let bus = privateBus::new();
    let (original, _) = service(&bus, "/", false);
    original
        .object_server()
        .remove::<linkFixture, _>("/devices/wifi")
        .unwrap();
    original
        .object_server()
        .at("/devices/wifi", wrongLinkFixture)
        .unwrap();
    assert_eq!(
        bus.reader(Duration::from_secs(3))
            .links(1)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    let mut pinned = bus.reader(Duration::from_secs(3));
    original
        .release_name("org.freedesktop.NetworkManager")
        .unwrap();
    let (_replacement, calls) = service(&bus, "/", false);
    original.close().unwrap();
    assert!(pinned.links(1).is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
