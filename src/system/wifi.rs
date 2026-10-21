//! Passive Wi-Fi inspection. Provider scope is explicit; no discovery or control.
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
