//! Native Wi-Fi inspection; active scan requests require the separate wifiScan feature.
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    io,
    time::{Duration, Instant},
};

/// NetworkManager global radio switches, not per-device connection or reachability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct networkManagerRadioState {
    pub provider: &'static str,
    pub softwareEnabled: bool,
    pub hardwareEnabled: bool,
}

/// Reads two existing NetworkManager properties without activation, scanning or writes.
/// Sequential reads are not atomic. Use an ordinary-user worker; the deadline is
/// cooperative and cannot interrupt blocking bus connection/authentication work.
/// Other operating systems return Unsupported; absence/denial remains a native error.
pub fn readNetworkManagerRadioState(timeout: Duration) -> io::Result<networkManagerRadioState> {
    let deadline = radioDeadline(timeout)?;
    #[cfg(target_os = "linux")]
    let result = crate::platform::linux::wifi::readRadio(deadline);
    #[cfg(not(target_os = "linux"))]
    let result = Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "NetworkManager radio inspection requires Linux",
    ));
    super::timeout::remaining(deadline)?;
    result
}

/// Native Windows PHY state. Unknown values remain distinguishable, including native zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum wifiRadioState {
    on,
    off,
    unknown(i32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct windowsWifiPhy {
    pub nativeIndex: u32,
    pub software: wifiRadioState,
    pub hardware: wifiRadioState,
}

/// Native GUID identifies the adapter; it is not an interface index or lifetime handle.
#[derive(Clone, PartialEq, Eq)]
pub struct windowsWifiInterface {
    pub nativeGuid: String,
    pub nativeState: i32,
    pub phys: Vec<windowsWifiPhy>,
}
impl std::fmt::Debug for windowsWifiInterface {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("windowsWifiInterface")
            .field("nativeGuid", &"<redacted>")
            .field("nativeState", &self.nativeState)
            .field("phys", &self.phys)
            .finish()
    }
}

/// CoreWLAN does not distinguish a powered-off interface from a failed power query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum macosWifiPower {
    on,
    offOrError,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct macosWifiInterface {
    /// BSD interface name, not a hardware identifier or retained lifetime handle.
    pub interfaceName: String,
    pub power: macosWifiPower,
}

/// Scope differs by provider: Linux global switches and Windows per-interface PHYs
/// and macOS ambiguous power reports retain their native meaning.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum wifiRadioSnapshot {
    networkManagerGlobal(networkManagerRadioState),
    macosInterfaces {
        interfaces: Vec<macosWifiInterface>,
    },
    windowsInterfaces {
        interfaces: Vec<windowsWifiInterface>,
    },
}

/// Passive native radio inspection, without scans, association details or credentials.
/// Linux uses existing NetworkManager global state; Windows queries Native Wi-Fi
/// interface/PHY state. At most 1024 Windows interfaces/64 PHYs each are copied;
/// the OS allocates before these bounds. Any failed interface query fails the snapshot.
/// Native state codes and unknown PHY values are retained. macOS returns CoreWLAN
/// interface power reports (false is offOrError) with at most 1024 copied interfaces.
/// Use a worker: synchronous native calls can finish after this cooperative deadline.
pub fn readWifiRadioState(timeout: Duration) -> io::Result<wifiRadioSnapshot> {
    let deadline = radioDeadline(timeout)?;
    #[cfg(target_os = "linux")]
    let result = crate::platform::linux::wifi::readRadio(deadline)
        .map(wifiRadioSnapshot::networkManagerGlobal);
    #[cfg(target_os = "windows")]
    let result = crate::platform::windows::wifi::readRadio(deadline);
    #[cfg(target_os = "macos")]
    let result = crate::platform::macos::wifi::readRadio(deadline);
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    let result = Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Native Wi-Fi radio inspection is unavailable",
    ));
    super::timeout::remaining(deadline)?;
    result
}

fn radioDeadline(timeout: Duration) -> io::Result<Instant> {
    if timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Radio query needs nonzero timeout",
        ));
    }
    Instant::now().checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Radio deadline is not representable",
        )
    })
}

/// Read-only NetworkManager Wi-Fi device metadata; native enum/flag values stay raw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct networkManagerWifiDevice {
    /// Object identity scoped to this snapshot's unique nativeOwner, not durable hardware identity.
    pub nativeObjectPath: String,
    /// NetworkManager backslash-escaped control-interface name; not necessarily the data interface.
    pub nativeInterfaceName: String,
    pub nativeState: u32,
    pub managed: bool,
    pub nativeMode: u32,
    /// Native link bitrate in Kb/s, not measured payload throughput or Internet bandwidth.
    pub bitrateKbps: u32,
    pub nativeCapabilities: u32,
    /// CLOCK_BOOTTIME milliseconds of last completed OS scan; -1 means never.
    /// Reading this field does not request a scan or prove that cached information is fresh.
    pub lastScanBootMs: i64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct networkManagerWifiSnapshot {
    pub provider: &'static str,
    /// Unique owner within this bus lifetime only; not durable across bus restarts.
    pub nativeOwner: String,
    pub devices: Vec<networkManagerWifiDevice>,
    pub truncated: bool,
}

/// Lists ordinary Wi-Fi devices (native DeviceType 2) from existing NetworkManager.
/// Reads selected metadata only; no AP/network identities, profile, scan, or control calls.
/// Requires the LastScan property (NetworkManager >= 1.12). Native failures fail the query.
/// Sequential observation is not atomic. The initial path reply is capped at 1MiB/4096 paths;
/// properties at 4096 bytes each and replies at 16MiB total, after native bus allocation.
/// At most 1..=1024 output records. Use an ordinary-user worker; timeout is cooperative.
/// Other OSes are Unsupported. This is not nl80211/iwd/wpa_supplicant or Wi-Fi P2P inventory.
pub fn listNetworkManagerWifiDevices(
    timeout: Duration,
    maxRecords: usize,
) -> io::Result<networkManagerWifiSnapshot> {
    if !(1..=1024).contains(&maxRecords) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Wi-Fi device query needs 1..=1024 records",
        ));
    }
    let deadline = radioDeadline(timeout)?;
    #[cfg(target_os = "linux")]
    let result = crate::platform::linux::wifi::listDevices(deadline, maxRecords);
    #[cfg(not(target_os = "linux"))]
    let result = Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "NetworkManager Wi-Fi device inspection requires Linux",
    ));
    super::timeout::remaining(deadline)?;
    result
}

/// Cached access-point data as reported by NetworkManager, not proof of current presence,
/// a completed connection, safe security configuration or authenticated radio identity.
#[derive(Clone, PartialEq, Eq)]
pub struct networkManagerAccessPoint {
    pub nativeDevicePath: String,
    pub nativeObjectPath: String,
    /// Raw 0..=32 bytes; no UTF-8 conversion. Empty may mean the name is unknown.
    pub ssid: Vec<u8>,
    /// Empty native BSSID becomes None; all-zero native addresses stay explicit Some.
    pub bssid: Option<[u8; 6]>,
    pub frequencyMhz: u32,
    /// Native signal quality, 0..=100 percent; not RSSI dBm.
    pub signalQualityPercent: u8,
    pub maxBitrateKbps: u32,
    /// Announced channel bandwidth; None only for native UnknownProperty on older NM.
    pub bandwidthMhz: Option<u32>,
    pub nativeMode: u32,
    pub nativeFlags: u32,
    pub nativeWpaFlags: u32,
    pub nativeRsnFlags: u32,
    /// CLOCK_BOOTTIME seconds; -1 means never seen in scan results.
    pub lastSeenBootSeconds: i32,
}
impl std::fmt::Debug for networkManagerAccessPoint {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("networkManagerAccessPoint")
            .field("identity", &"<redacted>")
            .field("frequencyMhz", &self.frequencyMhz)
            .field("signalQualityPercent", &self.signalQualityPercent)
            .field("maxBitrateKbps", &self.maxBitrateKbps)
            .field("bandwidthMhz", &self.bandwidthMhz)
            .field("nativeMode", &self.nativeMode)
            .field("nativeFlags", &self.nativeFlags)
            .field("nativeWpaFlags", &self.nativeWpaFlags)
            .field("nativeRsnFlags", &self.nativeRsnFlags)
            .field("lastSeenBootSeconds", &self.lastSeenBootSeconds)
            .finish()
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct networkManagerAccessPointSnapshot {
    pub provider: &'static str,
    /// Unique peer within this bus lifetime; paths are not durable hardware identities.
    pub nativeOwner: String,
    pub records: Vec<networkManagerAccessPoint>,
    pub truncated: bool,
}
impl std::fmt::Debug for networkManagerAccessPointSnapshot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("networkManagerAccessPointSnapshot")
            .field("provider", &self.provider)
            .field("recordCount", &self.records.len())
            .field("truncated", &self.truncated)
            .finish()
    }
}
/// Sanitized sensitive NetworkManager failure. Native error names/OS codes are retained without
/// keeping provider messages or their raw reply, which can expose network identities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct networkManagerQueryError {
    pub nativeErrorName: Option<String>,
    pub nativeOsError: Option<i32>,
}
impl std::fmt::Display for networkManagerQueryError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("NetworkManager query failed")
    }
}
impl std::error::Error for networkManagerQueryError {}

/// Explicit sensitive read of existing ordinary Wi-Fi device caches, without RequestScan.
/// Reads no saved profiles/passwords and makes no association or radio changes. Use an
/// ordinary-user worker: sequential calls are not atomic and the deadline is cooperative.
/// SSIDs/BSSIDs remain raw public data; Debug redaction is not encryption or zeroization.
/// 1..=1024 records, 4096 paths per list, 1MiB per path reply, 4096 bytes per property and
/// 16MiB aggregate replies, checked after native receipt. Native failures fail the result.
/// Provider failures use sanitized networkManagerQueryError sources with names/codes only.
/// Validation and expired deadlines remain local errors.
/// Other OSes are Unsupported for this explicit provider; they have different privacy APIs.
pub fn listNetworkManagerAccessPoints(
    timeout: Duration,
    maxRecords: usize,
) -> io::Result<networkManagerAccessPointSnapshot> {
    if !(1..=1024).contains(&maxRecords) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Cached Wi-Fi query needs 1..=1024 records",
        ));
    }
    let deadline = radioDeadline(timeout)?;
    #[cfg(target_os = "linux")]
    let result = crate::platform::linux::wifi::listAccessPoints(deadline, maxRecords);
    #[cfg(not(target_os = "linux"))]
    let result = Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "NetworkManager cached Wi-Fi inspection requires Linux",
    ));
    super::timeout::remaining(deadline)?;
    result
}

/// Untrusted native beacon/probe-response observation. This is not an association,
/// authenticated identity, current-presence or security-policy assertion.
#[derive(Clone, PartialEq, Eq)]
pub struct windowsBssRecord {
    pub nativeInterfaceGuid: String,
    pub ssid: Vec<u8>,
    pub bssid: [u8; 6],
    pub nativePhyId: u32,
    pub nativeBssType: i32,
    pub nativePhyType: i32,
    pub rssiDbm: i32,
    pub signalQualityPercent: u32,
    /// Raw native BOOLEAN byte; nonzero is true, with driver fallback semantics.
    pub nativeInRegDomain: u8,
    /// Beacon interval in 1024-microsecond time units.
    pub beaconPeriodTu: u16,
    pub nativeBeaconTimestamp: u64,
    /// Received-frame host timestamp, 100ns intervals since 1601-01-01.
    pub hostTimestampFiletime100ns: u64,
    pub nativeCapabilityInformation: u16,
    /// Raw kHz field; not valid for frequency-hopping PHYs.
    pub nativeCenterFrequencyKhz: u32,
    /// Raw reported rate-set length; the rate array is not copied/interpreted.
    pub nativeRateSetLength: u32,
    /// Bounded opaque beacon information elements, not validated IEEE TLVs.
    /// May contain private identifiers; callers must validate before parsing or storing.
    pub informationElements: Vec<u8>,
}
impl std::fmt::Debug for windowsBssRecord {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("windowsBssRecord")
            .field("identityAndInformationElements", &"<redacted>")
            .field("nativePhyType", &self.nativePhyType)
            .field("rssiDbm", &self.rssiDbm)
            .field("signalQualityPercent", &self.signalQualityPercent)
            .finish()
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct windowsBssSnapshot {
    pub records: Vec<windowsBssRecord>,
    pub truncated: bool,
}
impl std::fmt::Debug for windowsBssSnapshot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("windowsBssSnapshot")
            .field("recordCount", &self.records.len())
            .field("truncated", &self.truncated)
            .finish()
    }
}
/// Explicit Native Wi-Fi BSS cache read; can cause the OS location-consent prompt.
/// Call in ordinary-user context after a relevant user action. Native access-denied,
/// radio-off/service errors remain errors; no elevation, scan, connect or profile calls.
/// Bounds: 1..=1024 copied records, 1024 interfaces, 4096 BSS rows per native table,
/// 16MiB/table and aggregate, 32 SSID bytes and 2324 IE bytes/record, after allocation.
/// The deadline is cooperative; use a worker. Other OSes are Unsupported.
pub fn listWindowsWifiBss(timeout: Duration, maxRecords: usize) -> io::Result<windowsBssSnapshot> {
    if !(1..=1024).contains(&maxRecords) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "BSS query needs 1..=1024 records",
        ));
    }
    let deadline = radioDeadline(timeout)?;
    #[cfg(windows)]
    let result = crate::platform::windows::wifi::listBss(deadline, maxRecords);
    #[cfg(not(windows))]
    let result = Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Native Wi-Fi BSS inspection requires Windows",
    ));
    super::timeout::remaining(deadline)?;
    result
}
/// Native scopes remain explicit instead of inventing equivalent timestamps or security fields.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum wifiNetworkSnapshot {
    networkManager(networkManagerAccessPointSnapshot),
    windowsNative(windowsBssSnapshot),
    coreWlan(macosWifiCacheSnapshot),
}
/// Explicit sensitive cached-network inspection. Linux selects NetworkManager, Windows
/// Native Wi-Fi (which may prompt for location), macOS CoreWLAN. Does not request a scan.
/// Use a worker and handle native denial; raw fields remain sensitive despite Debug redaction.
pub fn listCachedWifiNetworks(
    timeout: Duration,
    maxRecords: usize,
) -> io::Result<wifiNetworkSnapshot> {
    #[cfg(target_os = "linux")]
    let result = listNetworkManagerAccessPoints(timeout, maxRecords)
        .map(wifiNetworkSnapshot::networkManager);
    #[cfg(windows)]
    let result = listWindowsWifiBss(timeout, maxRecords).map(wifiNetworkSnapshot::windowsNative);
    #[cfg(target_os = "macos")]
    let result = listMacosWifiCache(timeout, maxRecords).map(wifiNetworkSnapshot::coreWlan);
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    let result = {
        if !(1..=1024).contains(&maxRecords) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Cached Wi-Fi query needs 1..=1024 records",
            ));
        }
        let deadline = radioDeadline(timeout)?;
        super::timeout::remaining(deadline)?;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Cached Wi-Fi inspection is unavailable",
        ))
    };
    result
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct macosWifiChannel {
    pub nativeNumber: i64,
    pub nativeBand: i64,
    pub nativeWidth: i64,
}
/// CoreWLAN cache observation; nil identities are unavailable, without a known cause.
/// No last-seen timestamp, quality percentage or security verdict is invented.
#[derive(Clone, PartialEq, Eq)]
pub struct macosWifiNetwork {
    pub interfaceName: String,
    /// None is native nil; Some(empty) is preserved separately from unavailable data.
    pub ssid: Option<Vec<u8>>,
    pub bssid: Option<[u8; 6]>,
    pub channel: Option<macosWifiChannel>,
    pub rssiDbm: i64,
    pub noiseDbm: i64,
    pub beaconIntervalMs: i64,
    pub reportedIbss: bool,
    /// Opaque untrusted beacon/probe-response bytes, not validated IEEE TLVs.
    /// None can be native nil or a library withholding decision; inspect the flag.
    pub informationElements: Option<Vec<u8>>,
    /// Library skipped IE access when protected identities were unavailable/placeholders.
    /// This is a reader decision, not a native authorization-status assertion.
    pub informationElementsWithheld: bool,
}
impl std::fmt::Debug for macosWifiNetwork {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("macosWifiNetwork")
            .field("identityAndInformationElements", &"<redacted>")
            .field("rssiDbm", &self.rssiDbm)
            .field("noiseDbm", &self.noiseDbm)
            .finish()
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct macosWifiCacheSnapshot {
    pub records: Vec<macosWifiNetwork>,
    pub truncated: bool,
}
impl std::fmt::Debug for macosWifiCacheSnapshot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("macosWifiCacheSnapshot")
            .field("recordCount", &self.records.len())
            .field("truncated", &self.truncated)
            .finish()
    }
}
/// Explicit sensitive CoreWLAN cache read through client-vended interfaces. Nil cache
/// is an error; an empty set is empty native cache, not proof of permission or absence.
/// Location policy may make SSID/BSSID unavailable. No scan, explicit authorization API,
/// profile, association, keychain or radio change is performed. Host UI owns consent.
/// Bounds after native allocation: 1024 interfaces/4096 cached objects per interface,
/// 1..=1024 output records, 32 SSID bytes/64KiB IE bytes each, 16MiB copied NSData total.
/// Names cap255 UTF-16 units. Deadline is cooperative; use an ordinary-user worker.
pub fn listMacosWifiCache(
    timeout: Duration,
    maxRecords: usize,
) -> io::Result<macosWifiCacheSnapshot> {
    if !(1..=1024).contains(&maxRecords) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "CoreWLAN cache query needs 1..=1024 records",
        ));
    }
    let deadline = radioDeadline(timeout)?;
    #[cfg(target_os = "macos")]
    let result = crate::platform::macos::wifi::listCache(deadline, maxRecords);
    #[cfg(not(target_os = "macos"))]
    let result = Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "CoreWLAN cache inspection requires macOS",
    ));
    super::timeout::remaining(deadline)?;
    result
}

/// Core Location native authorization status; not an effective Wi-Fi permission verdict.
#[cfg(feature = "wifiAccess")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum macosLocationAuthorization {
    notDetermined,
    restricted,
    denied,
    authorizedAlways,
    authorizedWhenInUse,
    unknown(i32),
}
#[cfg(feature = "wifiAccess")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct macosWifiLocationAccess {
    pub servicesEnabled: bool,
    pub authorization: macosLocationAuthorization,
}
/// Optional one-shot current-process location status without coordinates, permission
/// requests, manager/delegate creation, tracking or Wi-Fi data queries. Use a worker:
/// native calls are synchronous, sequential and only cooperatively deadline-bounded.
/// A snapshot is not an authorization token or proof of effective/future Wi-Fi access,
/// app foreground state or precise accuracy. Unknown status codes remain explicit.
/// Uses the compatibility class status getter; live GUI hosts should prefer their
/// manager delegate's current status. Other OSes are Unsupported for this provider.
#[cfg(feature = "wifiAccess")]
pub fn readMacosWifiLocationAccess(timeout: Duration) -> io::Result<macosWifiLocationAccess> {
    let deadline = radioDeadline(timeout)?;
    #[cfg(target_os = "macos")]
    let result = crate::platform::macos::access::readLocationAccess(deadline);
    #[cfg(not(target_os = "macos"))]
    let result = Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Core Location status inspection requires macOS",
    ));
    super::timeout::remaining(deadline)?;
    result
}

/// Sequential NetworkManager device/link evidence, not an Internet-reachability verdict.
#[derive(Clone, PartialEq, Eq)]
pub struct networkManagerWifiLink {
    pub nativeDevicePath: String,
    /// NetworkManager escaped control-interface name, not necessarily the OS data name.
    pub nativeInterfaceName: String,
    pub nativeState: u32,
    pub nativeMode: u32,
    /// Current native link rate in Kb/s; not measured application throughput.
    pub bitrateKbps: u32,
    /// None for the native root sentinel; not proof of radio-off or Internet failure.
    /// A path is a bus-lifetime AP reference, not a durable network identity.
    pub activeAccessPointPath: Option<String>,
}
impl std::fmt::Debug for networkManagerWifiLink {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("networkManagerWifiLink")
            .field("identity", &"<redacted>")
            .field("nativeState", &self.nativeState)
            .field("nativeMode", &self.nativeMode)
            .field("bitrateKbps", &self.bitrateKbps)
            .finish()
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct networkManagerWifiLinkSnapshot {
    pub nativeOwner: String,
    pub links: Vec<networkManagerWifiLink>,
    pub truncated: bool,
}
impl std::fmt::Debug for networkManagerWifiLinkSnapshot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("networkManagerWifiLinkSnapshot")
            .field("linkCount", &self.links.len())
            .field("truncated", &self.truncated)
            .finish()
    }
}
/// Reads selected current-link properties from existing ordinary NM Wi-Fi devices.
/// No scans, AP cache enumeration, SSID/BSSID, profile, secret or control calls.
/// Native state/mode remain raw. Fields are sequential and may change during the query;
/// AP presence does not prove completed activation or authenticated identity.
/// Bounds match the device reader; sensitive failures use networkManagerQueryError.
/// Use an ordinary-user worker; timeout is cooperative. Other OSes are Unsupported.
pub fn listNetworkManagerWifiLinks(
    timeout: Duration,
    maxRecords: usize,
) -> io::Result<networkManagerWifiLinkSnapshot> {
    if !(1..=1024).contains(&maxRecords) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Wi-Fi link query needs 1..=1024 records",
        ));
    }
    let deadline = radioDeadline(timeout)?;
    #[cfg(target_os = "linux")]
    let result = crate::platform::linux::wifi::listLinks(deadline, maxRecords);
    #[cfg(not(target_os = "linux"))]
    let result = Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "NetworkManager Wi-Fi link inspection requires Linux",
    ));
    super::timeout::remaining(deadline)?;
    result
}

/// Native current connection; profile-name storage returned by Windows is not copied.
#[derive(Clone, PartialEq, Eq)]
pub struct windowsWifiConnection {
    pub nativeState: i32,
    pub nativeConnectionMode: i32,
    pub ssid: Vec<u8>,
    pub bssid: [u8; 6],
    pub nativeBssType: i32,
    pub nativePhyType: i32,
    pub nativePhyIndex: u32,
    pub signalQualityPercent: u32,
    /// Raw ulRxRate/ulTxRate reports; no inferred unit conversion or payload throughput.
    pub nativeRxRate: u32,
    pub nativeTxRate: u32,
    pub nativeSecurityEnabled: i32,
    pub nativeOneXEnabled: i32,
    pub nativeAuthAlgorithm: i32,
    pub nativeCipherAlgorithm: i32,
}
impl std::fmt::Debug for windowsWifiConnection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("windowsWifiConnection")
            .field("identity", &"<redacted>")
            .field("nativeState", &self.nativeState)
            .field("nativeConnectionMode", &self.nativeConnectionMode)
            .field("signalQualityPercent", &self.signalQualityPercent)
            .finish()
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct windowsWifiLink {
    pub nativeInterfaceGuid: String,
    /// Earlier enumeration state, which can differ from the later connection query.
    pub enumeratedState: i32,
    /// None only for native ERROR_INVALID_STATE, not access denial or other failure.
    pub connection: Option<windowsWifiConnection>,
}
impl std::fmt::Debug for windowsWifiLink {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("windowsWifiLink")
            .field("identity", &"<redacted>")
            .field("enumeratedState", &self.enumeratedState)
            .field("connection", &self.connection)
            .finish()
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct windowsWifiLinkSnapshot {
    pub links: Vec<windowsWifiLink>,
    pub truncated: bool,
}
impl std::fmt::Debug for windowsWifiLinkSnapshot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("windowsWifiLinkSnapshot")
            .field("linkCount", &self.links.len())
            .field("truncated", &self.truncated)
            .finish()
    }
}
/// Explicit sensitive current-connection query. Windows may prompt for location consent;
/// access denial remains an error. Use an ordinary-user worker after a relevant action.
/// No scan, profile/secret lookup, settings change, impersonation or elevation occurs.
/// Native data includes profile-name storage, which is omitted from returned Rust data.
/// Sequential snapshots are not atomic or Internet/security verdicts. Copies are bounded
/// to 1024 interfaces and 1MiB per native connection reply, after native allocation.
/// Timeout is cooperative; other operating systems return Unsupported.
pub fn listWindowsWifiLinks(
    timeout: Duration,
    maxRecords: usize,
) -> io::Result<windowsWifiLinkSnapshot> {
    if !(1..=1024).contains(&maxRecords) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Wi-Fi link query needs 1..=1024 records",
        ));
    }
    let deadline = radioDeadline(timeout)?;
    #[cfg(windows)]
    let result = crate::platform::windows::wifi::listLinks(deadline, maxRecords);
    #[cfg(not(windows))]
    let result = Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Native Wi-Fi link inspection requires Windows",
    ));
    super::timeout::remaining(deadline)?;
    result
}

/// CoreWLAN current-interface evidence. Nil/zero/false can reflect native query errors.
#[derive(Clone, PartialEq)]
pub struct macosWifiLink {
    pub interfaceName: String,
    pub power: macosWifiPower,
    /// False also means native error; not a connection/reachability verdict.
    pub reportedServiceActive: bool,
    pub nativeMode: i64,
    pub nativePhyMode: i64,
    pub nativeSecurity: i64,
    /// Native nil is unavailable; it does not distinguish denial, error or nonparticipation.
    pub ssid: Option<Vec<u8>>,
    pub bssid: Option<[u8; 6]>,
    pub channel: Option<macosWifiChannel>,
    /// Native zero is also returned for errors or nonparticipation.
    pub rssiDbm: i64,
    pub noiseDbm: i64,
    /// Native Mbps report, not measured throughput; zero also means error/nonparticipation.
    pub transmitRateMbps: f64,
}
impl std::fmt::Debug for macosWifiLink {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("macosWifiLink")
            .field("identity", &"<redacted>")
            .field("power", &self.power)
            .field("nativeMode", &self.nativeMode)
            .field("rssiDbm", &self.rssiDbm)
            .field("noiseDbm", &self.noiseDbm)
            .finish()
    }
}
#[derive(Clone, PartialEq)]
pub struct macosWifiLinkSnapshot {
    pub links: Vec<macosWifiLink>,
    pub truncated: bool,
}
impl std::fmt::Debug for macosWifiLinkSnapshot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("macosWifiLinkSnapshot")
            .field("linkCount", &self.links.len())
            .field("truncated", &self.truncated)
            .finish()
    }
}
/// Explicit sensitive current-link read via client-vended CoreWLAN interfaces.
/// Native unavailable identities/zero/false are retained without inferring their cause.
/// No cache enumeration, IE/profile/keychain/credential, scan or control calls.
/// Host app owns consent/signing/lifecycle. Use an ordinary-user worker; deadline is
/// cooperative. Copies: 1024 interfaces, 255 UTF-16 name units, 32 SSID bytes, 17 BSSID
/// units, 16MiB total NSData bytes, all after native allocation. Other OSes Unsupported.
pub fn listMacosWifiLinks(
    timeout: Duration,
    maxRecords: usize,
) -> io::Result<macosWifiLinkSnapshot> {
    if !(1..=1024).contains(&maxRecords) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Wi-Fi link query needs 1..=1024 records",
        ));
    }
    let deadline = radioDeadline(timeout)?;
    #[cfg(target_os = "macos")]
    let result = crate::platform::macos::wifi::listLinks(deadline, maxRecords);
    #[cfg(not(target_os = "macos"))]
    let result = Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "CoreWLAN link inspection requires macOS",
    ));
    super::timeout::remaining(deadline)?;
    result
}
/// Native current-link scopes remain explicit; no fabricated universal connected boolean.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum wifiLinkSnapshot {
    networkManager(networkManagerWifiLinkSnapshot),
    windowsNative(windowsWifiLinkSnapshot),
    coreWlan(macosWifiLinkSnapshot),
}
/// Selects NetworkManager on Linux, Native Wi-Fi on Windows, CoreWLAN on macOS.
/// Explicit sensitive read: Windows may prompt for location; native errors fail the query.
/// Use an ordinary-user worker after a relevant action. No scans, credentials or writes.
/// Native states, units, unavailable data and sequential/racy scope remain provider-specific.
pub fn listWifiLinks(timeout: Duration, maxRecords: usize) -> io::Result<wifiLinkSnapshot> {
    #[cfg(target_os = "linux")]
    let result =
        listNetworkManagerWifiLinks(timeout, maxRecords).map(wifiLinkSnapshot::networkManager);
    #[cfg(windows)]
    let result = listWindowsWifiLinks(timeout, maxRecords).map(wifiLinkSnapshot::windowsNative);
    #[cfg(target_os = "macos")]
    let result = listMacosWifiLinks(timeout, maxRecords).map(wifiLinkSnapshot::coreWlan);
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    let result = {
        if !(1..=1024).contains(&maxRecords) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Wi-Fi link query needs 1..=1024 records",
            ));
        }
        let deadline = radioDeadline(timeout)?;
        super::timeout::remaining(deadline)?;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Native Wi-Fi link inspection is unavailable",
        ))
    };
    result
}

/// Acknowledged request only; NetworkManager may finish scanning later or fail afterward.
#[cfg(feature = "wifiScan")]
#[derive(Clone, PartialEq, Eq)]
pub struct networkManagerScanReceipt {
    pub nativeOwner: String,
    pub nativeDevicePath: String,
    /// Earlier CLOCK_BOOTTIME scan timestamp; -1 means never. Not this request's result.
    pub previousLastScanBootMs: i64,
}
#[cfg(feature = "wifiScan")]
impl std::fmt::Debug for networkManagerScanReceipt {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("networkManagerScanReceipt")
            .field("target", &"<redacted>")
            .field("previousLastScanBootMs", &self.previousLastScanBootMs)
            .finish()
    }
}
/// Sanitized request failure. An attempted submission may have affected the radio even
/// when the reply times out or is lost; never blindly retry or interpret it as cancelled.
#[cfg(feature = "wifiScan")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct networkManagerScanError {
    pub submissionAttempted: bool,
    pub cause: networkManagerQueryError,
}
#[cfg(feature = "wifiScan")]
impl std::fmt::Display for networkManagerScanError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("NetworkManager scan request failed")
    }
}
#[cfg(feature = "wifiScan")]
impl std::error::Error for networkManagerScanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}
/// Explicit active scan request, with no directed-SSID options. Use the nativeOwner and
/// device path from a recent NM snapshot; owner mismatch fails before submission.
/// Success is acknowledgment, not scan completion or fresh cache. No automatic retries,
/// radio/settings changes, profile/secret lookups, elevation or consent bypass.
/// The OS controls scan/probe scheduling and authorization; call from an ordinary-user
/// worker after a user action. Timeout is cooperative and cannot retract a sent request.
/// Backend failures contain networkManagerScanError; invalid timeout/Unsupported errors
/// occur before submission. Completion/lifecycle and non-Linux providers remain separate.
#[cfg(feature = "wifiScan")]
pub fn requestNetworkManagerWifiScan(
    timeout: Duration,
    nativeOwner: &str,
    nativeDevicePath: &str,
) -> io::Result<networkManagerScanReceipt> {
    let deadline = radioDeadline(timeout)?;
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::wifi::requestScan(deadline, nativeOwner, nativeDevicePath)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (deadline, nativeOwner, nativeDevicePath);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "NetworkManager scan requests require Linux",
        ))
    }
}

/// A later native scan-finished timestamp was observed, without a per-request causal ID.
#[cfg(feature = "wifiScanAsync")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct networkManagerScanObservation {
    pub receipt: networkManagerScanReceipt,
    pub observedLastScanBootMs: i64,
}
#[cfg(feature = "wifiScanAsync")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct networkManagerScanWaitError {
    pub submissionAttempted: bool,
    /// Some only after successful native acknowledgment; an error does not retract it.
    pub receipt: Option<networkManagerScanReceipt>,
    pub cause: networkManagerQueryError,
}
#[cfg(feature = "wifiScanAsync")]
impl std::fmt::Display for networkManagerScanWaitError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("NetworkManager scan observation failed")
    }
}
#[cfg(feature = "wifiScanAsync")]
impl std::error::Error for networkManagerScanWaitError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}
/// Subscribes before the baseline, requests one scan, then observes a later LastScan.
/// A later timestamp is scan-finished evidence, not proof that this request caused it.
/// Uses the caller's Tokio runtime with time enabled; no runtime is created. One deadline
/// covers setup, acknowledgment and observation. Dropping/timing out cannot cancel RF work.
/// Failures preserve attempted/acknowledged state through networkManagerScanWaitError;
/// invalid timeout/target and Unsupported return before submission. Signals/replies have
/// bounded post-native copies; no hard native-memory or gap-free delivery guarantee.
/// No automatic retry/reconnect, cache/SSID/secret read or permission bypass occurs.
#[cfg(feature = "wifiScanAsync")]
pub async fn requestNetworkManagerWifiScanAndWait(
    timeout: Duration,
    nativeOwner: &str,
    nativeDevicePath: &str,
) -> io::Result<networkManagerScanObservation> {
    let deadline = radioDeadline(timeout)?;
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::scan::requestAndWait(deadline, nativeOwner, nativeDevicePath).await
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (deadline, nativeOwner, nativeDevicePath);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "NetworkManager scan observation requires Linux",
        ))
    }
}

/// Native WlanScan acknowledgment only; neither scan completion nor fresh-cache evidence.
#[cfg(feature = "wifiScan")]
#[derive(Clone, PartialEq, Eq)]
pub struct windowsScanReceipt {
    pub nativeInterfaceGuid: String,
}
#[cfg(feature = "wifiScan")]
impl std::fmt::Debug for windowsScanReceipt {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("windowsScanReceipt")
            .field("target", &"<redacted>")
            .finish()
    }
}
#[cfg(feature = "wifiScan")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct windowsScanError {
    pub submissionAttempted: bool,
    pub nativeOsError: Option<i32>,
}
#[cfg(feature = "wifiScan")]
impl std::fmt::Display for windowsScanError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Windows Wi-Fi scan request failed")
    }
}
#[cfg(feature = "wifiScan")]
impl std::error::Error for windowsScanError {}
/// Explicit native RF scan request. Windows can prompt for location; native denial fails.
/// A canonical interface GUID from a current snapshot is validated and matched against
/// native enumeration before one WlanScan with no directed SSID/IE arguments. Success is
/// acknowledgment only. No retries, credentials/profiles, radio changes or elevation.
/// Use an ordinary-user worker after a relevant action; timeout is cooperative and cannot
/// retract a request. Native failures retain attempted state/code through windowsScanError.
/// Invalid timeout and non-Windows Unsupported return before submission. Completion and
/// driver/consent/lifecycle behavior require separate native proofs.
#[cfg(feature = "wifiScan")]
pub fn requestWindowsWifiScan(
    timeout: Duration,
    nativeInterfaceGuid: &str,
) -> io::Result<windowsScanReceipt> {
    let deadline = radioDeadline(timeout)?;
    #[cfg(windows)]
    {
        crate::platform::windows::wifi::requestScan(deadline, nativeInterfaceGuid)
    }
    #[cfg(not(windows))]
    {
        let _ = (deadline, nativeInterfaceGuid);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Native Wi-Fi scan requests require Windows",
        ))
    }
}
/// A provider-specific live target, not durable identity or an authorization credential.
#[cfg(feature = "wifiScan")]
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum wifiScanTarget {
    coreWlan {
        interfaceName: String,
    },
    networkManager {
        nativeOwner: String,
        nativeDevicePath: String,
    },
    windowsNative {
        nativeInterfaceGuid: String,
    },
}
#[cfg(feature = "wifiScan")]
impl std::fmt::Debug for wifiScanTarget {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::coreWlan { .. } => formatter.write_str("wifiScanTarget::coreWlan(<redacted>)"),
            Self::networkManager { .. } => {
                formatter.write_str("wifiScanTarget::networkManager(<redacted>)")
            }
            Self::windowsNative { .. } => {
                formatter.write_str("wifiScanTarget::windowsNative(<redacted>)")
            }
        }
    }
}
#[cfg(feature = "wifiScan")]
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum wifiScanReceipt {
    coreWlan(macosScanReceipt),
    networkManager(networkManagerScanReceipt),
    windowsNative(windowsScanReceipt),
}
/// Submit exactly one explicit provider scan request. NM/Windows receipts acknowledge
/// submission; CoreWLAN blocks until its native result set returns, copying only a count.
/// No provider fallback, extra completion wait, automatic cache read or retry. A target
/// for a different OS returns Unsupported. Apply the selected provider's consent,
/// ordinary-user, timeout/uncertainty and lifetime requirements.
#[cfg(feature = "wifiScan")]
pub fn requestWifiScan(timeout: Duration, target: &wifiScanTarget) -> io::Result<wifiScanReceipt> {
    match target {
        wifiScanTarget::coreWlan { interfaceName } => {
            requestMacosWifiScan(timeout, interfaceName).map(wifiScanReceipt::coreWlan)
        }
        wifiScanTarget::networkManager {
            nativeOwner,
            nativeDevicePath,
        } => requestNetworkManagerWifiScan(timeout, nativeOwner, nativeDevicePath)
            .map(wifiScanReceipt::networkManager),
        wifiScanTarget::windowsNative {
            nativeInterfaceGuid,
        } => {
            requestWindowsWifiScan(timeout, nativeInterfaceGuid).map(wifiScanReceipt::windowsNative)
        }
    }
}

/// CoreWLAN returned a native scan result set; only its count was copied into this receipt.
#[cfg(feature = "wifiScan")]
#[derive(Clone, PartialEq, Eq)]
pub struct macosScanReceipt {
    pub interfaceName: String,
    pub returnedNetworkCount: usize,
}
#[cfg(feature = "wifiScan")]
impl std::fmt::Debug for macosScanReceipt {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("macosScanReceipt")
            .field("target", &"<redacted>")
            .field("returnedNetworkCount", &self.returnedNetworkCount)
            .finish()
    }
}
#[cfg(feature = "wifiScan")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum macosScanErrorDomain {
    coreWlan,
    posix,
    osStatus,
    cocoa,
    other,
}
#[cfg(feature = "wifiScan")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct macosScanError {
    pub submissionAttempted: bool,
    pub nativeDomain: Option<macosScanErrorDomain>,
    pub nativeCode: Option<i64>,
}
#[cfg(feature = "wifiScan")]
impl std::fmt::Display for macosScanError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("CoreWLAN scan failed")
    }
}
#[cfg(feature = "wifiScan")]
impl std::error::Error for macosScanError {}
#[cfg(feature = "wifiScan")]
#[derive(Clone, PartialEq, Eq)]
pub struct macosWifiScanSnapshot {
    pub receipt: macosScanReceipt,
    /// Returned scan observations; native set order is unspecified. Debug redacts identities.
    pub records: Vec<macosWifiNetwork>,
    pub truncated: bool,
}
#[cfg(feature = "wifiScan")]
impl std::fmt::Debug for macosWifiScanSnapshot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("macosWifiScanSnapshot")
            .field("receipt", &self.receipt)
            .field("recordCount", &self.records.len())
            .field("truncated", &self.truncated)
            .finish()
    }
}
/// Explicit blocking CoreWLAN scan, no directed SSID and includeHidden=false. Native
/// method returns a result set; this count-only operation does not copy its identities.
/// Use an ordinary-user worker after a relevant action; host owns consent/signing.
/// No cache, profiles, keychain, credentials, radio changes, elevation or retries.
/// Timeout is cooperative and cannot stop native scanning; native errors retain category,
/// code and attempted state through macosScanError without description/userInfo objects.
/// Other OSes Unsupported. Actual RF/consent/driver behavior remains unverified.
#[cfg(feature = "wifiScan")]
pub fn requestMacosWifiScan(
    timeout: Duration,
    interfaceName: &str,
) -> io::Result<macosScanReceipt> {
    let deadline = radioDeadline(timeout)?;
    #[cfg(target_os = "macos")]
    {
        crate::platform::macos::wifi::requestScan(deadline, interfaceName)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (deadline, interfaceName);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "CoreWLAN scan requests require macOS",
        ))
    }
}
/// Performs one active CoreWLAN scan and copies its returned observations, not a later
/// cache query. 1..=1024 copied records; 4096 native result limit after allocation.
/// Existing 32-byte SSID/64KiB IE/16MiB aggregate copy bounds and conservative IE guard
/// apply. Missing identities/zero values retain native ambiguity, no fresh/secure identity
/// verdict. This repeats RF work if called after requestMacosWifiScan; choose one operation.
#[cfg(feature = "wifiScan")]
pub fn scanMacosWifiNetworks(
    timeout: Duration,
    interfaceName: &str,
    maxRecords: usize,
) -> io::Result<macosWifiScanSnapshot> {
    if !(1..=1024).contains(&maxRecords) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Wi-Fi scan results need 1..=1024 records",
        ));
    }
    let deadline = radioDeadline(timeout)?;
    #[cfg(target_os = "macos")]
    {
        crate::platform::macos::wifi::scanNetworks(deadline, interfaceName, maxRecords)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (deadline, interfaceName);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "CoreWLAN scan results require macOS",
        ))
    }
}

/// ACM scan-complete notification observed after registration and one accepted request.
/// Native notices carry no request ID; another scan may have caused the notification.
#[cfg(feature = "wifiScan")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct windowsScanObservation {
    pub receipt: windowsScanReceipt,
}
#[cfg(feature = "wifiScan")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct windowsScanWaitError {
    pub submissionAttempted: bool,
    pub receipt: Option<windowsScanReceipt>,
    pub nativeOsError: Option<i32>,
    /// WLAN_REASON_CODE from scan-fail notification, not a Win32 OS status.
    pub nativeReasonCode: Option<u32>,
    pub notificationLoss: bool,
    pub cleanupNativeError: Option<i32>,
    /// Native unregister and close both failed: state retained to avoid use-after-free.
    pub callbackStateRetained: bool,
}
#[cfg(feature = "wifiScan")]
impl std::fmt::Display for windowsScanWaitError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Windows Wi-Fi scan observation failed")
    }
}
#[cfg(feature = "wifiScan")]
impl std::error::Error for windowsScanWaitError {}
/// Register ACM notifications, submit one native scan, then wait for selected-interface
/// completion/failure/removal. No per-request causal completion or fresh-cache guarantee.
/// Use an ordinary-user worker; Windows may prompt/deny location. Callbacks copy only a
/// bounded scalar notice/reason, no profile/SSID/IE payloads, native calls or logging.
/// One cooperative deadline includes teardown; it cannot interrupt native calls or prove
/// RF cancellation. No retry, cache read, elevation or hidden runtime/worker is created.
/// Never call from a native notification callback or DllMain. Teardown failures are
/// visible; if both unregister/close fail, callback state is retained
/// until process exit instead of freeing potentially live memory. Other OSes Unsupported.
#[cfg(feature = "wifiScan")]
pub fn requestWindowsWifiScanAndWait(
    timeout: Duration,
    nativeInterfaceGuid: &str,
) -> io::Result<windowsScanObservation> {
    let deadline = radioDeadline(timeout)?;
    #[cfg(windows)]
    {
        crate::platform::windows::wifi::requestScanAndWait(deadline, nativeInterfaceGuid)
    }
    #[cfg(not(windows))]
    {
        let _ = (deadline, nativeInterfaceGuid);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Native Wi-Fi scan observation requires Windows",
        ))
    }
}

#[cfg(feature = "wifiScanAsync")]
#[path = "wifi/scan.rs"]
mod scanAsync;
#[cfg(feature = "wifiScanAsync")]
pub use scanAsync::{requestWifiScanAndWait, wifiScanDispatchError, wifiScanObservation};
