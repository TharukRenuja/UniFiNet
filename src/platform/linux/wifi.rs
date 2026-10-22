#![allow(non_snake_case, non_camel_case_types)]
use crate::system::{
    timeout::remaining,
    wifi::{
        networkManagerAccessPoint, networkManagerAccessPointSnapshot, networkManagerQueryError,
        networkManagerRadioState, networkManagerWifiDevice, networkManagerWifiLink,
        networkManagerWifiLinkSnapshot, networkManagerWifiSnapshot,
    },
};
use std::{collections::HashSet, io, time::Instant};
use zbus::{
    blocking::{Connection, connection::Builder, fdo::DBusProxy},
    names::{BusName, OwnedUniqueName},
    zvariant::{OwnedObjectPath, OwnedValue},
};

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn decodeRadio(software: OwnedValue, hardware: OwnedValue) -> io::Result<networkManagerRadioState> {
    Ok(networkManagerRadioState {
        provider: "networkManager",
        softwareEnabled: bool::try_from(software)
            .map_err(|_| invalid("NetworkManager radio property is not boolean"))?,
        hardwareEnabled: bool::try_from(hardware)
            .map_err(|_| invalid("NetworkManager radio property is not boolean"))?,
    })
}
struct reader {
    connection: Connection,
    owner: OwnedUniqueName,
    deadline: Instant,
    receivedBytes: usize,
}
impl reader {
    fn connect(deadline: Instant) -> io::Result<Self> {
        let connection = Builder::system()
            .map_err(io::Error::other)?
            .method_timeout(remaining(deadline)?)
            .build()
            .map_err(io::Error::other)?;
        Self::new(connection, deadline)
    }
    fn new(connection: Connection, deadline: Instant) -> io::Result<Self> {
        remaining(deadline)?;
        let bus = DBusProxy::new(&connection).map_err(io::Error::other)?;
        let result = bus.get_name_owner(
            BusName::try_from("org.freedesktop.NetworkManager").map_err(io::Error::other)?,
        );
        remaining(deadline)?;
        let owner = result.map_err(io::Error::other)?;
        Ok(Self {
            connection,
            owner,
            deadline,
            receivedBytes: 0,
        })
    }
    fn checkReply(&mut self, message: &zbus::Message, maxBytes: usize) -> io::Result<()> {
        remaining(self.deadline)?;
        let length = message.data().len();
        self.receivedBytes = self
            .receivedBytes
            .checked_add(length)
            .ok_or_else(|| invalid("NetworkManager reply budget overflow"))?;
        if length > maxBytes || self.receivedBytes > 16 * 1024 * 1024 {
            return Err(invalid("NetworkManager reply exceeds byte budget"));
        }
        Ok(())
    }
    fn reply(
        &mut self,
        result: zbus::Result<zbus::Message>,
        maxBytes: usize,
    ) -> io::Result<zbus::Message> {
        remaining(self.deadline)?;
        match result {
            Ok(message) => {
                self.checkReply(&message, maxBytes)?;
                Ok(message)
            }
            Err(error) => {
                if let zbus::Error::MethodError(_, _, message) = &error {
                    self.checkReply(message, maxBytes)?;
                }
                Err(io::Error::other(error))
            }
        }
    }
    fn property(&mut self, path: &str, interface: &str, name: &str) -> io::Result<OwnedValue> {
        remaining(self.deadline)?;
        // Unique-owner calls cannot activate or silently switch to a replacement service.
        let result = self.connection.call_method(
            Some(self.owner.as_str()),
            path,
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &(interface, name),
        );
        let message = self.reply(result, 4096)?;
        message.body().deserialize().map_err(io::Error::other)
    }
    fn typed<T: TryFrom<OwnedValue>>(
        &mut self,
        path: &str,
        interface: &str,
        name: &str,
    ) -> io::Result<T> {
        T::try_from(self.property(path, interface, name)?)
            .map_err(|_| invalid("NetworkManager property has the wrong type"))
    }
    fn radio(&mut self) -> io::Result<networkManagerRadioState> {
        let path = "/org/freedesktop/NetworkManager";
        let interface = "org.freedesktop.NetworkManager";
        decodeRadio(
            self.property(path, interface, "WirelessEnabled")?,
            self.property(path, interface, "WirelessHardwareEnabled")?,
        )
    }
    fn paths(
        &mut self,
        path: &str,
        interface: &str,
        method: &str,
    ) -> io::Result<Vec<OwnedObjectPath>> {
        remaining(self.deadline)?;
        let result = self.connection.call_method(
            Some(self.owner.as_str()),
            path,
            Some(interface),
            method,
            &(),
        );
        let message = self.reply(result, 1024 * 1024)?;
        let paths: Vec<OwnedObjectPath> = message.body().deserialize().map_err(io::Error::other)?;
        validatePaths(&paths)?;
        Ok(paths)
    }
    fn devicePaths(&mut self) -> io::Result<Vec<OwnedObjectPath>> {
        self.paths(
            "/org/freedesktop/NetworkManager",
            "org.freedesktop.NetworkManager",
            "GetDevices",
        )
    }
    fn optionalU32(&mut self, path: &str, interface: &str, name: &str) -> io::Result<Option<u32>> {
        match self.typed::<u32>(path, interface, name) {
            Ok(value) => Ok(Some(value)),
            Err(error) => {
                let missing = matches!(error.get_ref().and_then(|source| source.downcast_ref::<zbus::Error>()),
                    Some(zbus::Error::MethodError(name, _, _)) if name.as_str() == "org.freedesktop.DBus.Error.UnknownProperty");
                if missing { Ok(None) } else { Err(error) }
            }
        }
    }
    fn accessPoints(&mut self, maxRecords: usize) -> io::Result<networkManagerAccessPointSnapshot> {
        let mut records = Vec::new();
        let mut truncated = false;
        'devices: for devicePath in self.devicePaths()? {
            let device = "org.freedesktop.NetworkManager.Device";
            if self.typed::<u32>(devicePath.as_str(), device, "DeviceType")? != 2 {
                continue;
            }
            let paths = self.paths(
                devicePath.as_str(),
                "org.freedesktop.NetworkManager.Device.Wireless",
                "GetAllAccessPoints",
            )?;
            for path in paths {
                if records.len() == maxRecords {
                    truncated = true;
                    break 'devices;
                }
                let interface = "org.freedesktop.NetworkManager.AccessPoint";
                let path = path.as_str();
                let ssid: Vec<u8> = self.typed(path, interface, "Ssid")?;
                if ssid.len() > 32 {
                    return Err(invalid("Cached SSID exceeds 32 bytes"));
                }
                let bssid = decodeBssid(&self.typed::<String>(path, interface, "HwAddress")?)?;
                let signalQualityPercent: u8 = self.typed(path, interface, "Strength")?;
                if signalQualityPercent > 100 {
                    return Err(invalid("Invalid cached signal quality"));
                }
                let lastSeenBootSeconds: i32 = self.typed(path, interface, "LastSeen")?;
                if lastSeenBootSeconds < -1 {
                    return Err(invalid("Invalid cached last-seen timestamp"));
                }
                records.push(networkManagerAccessPoint {
                    nativeDevicePath: devicePath.as_str().to_owned(),
                    nativeObjectPath: path.to_owned(),
                    ssid,
                    bssid,
                    signalQualityPercent,
                    lastSeenBootSeconds,
                    frequencyMhz: self.typed(path, interface, "Frequency")?,
                    maxBitrateKbps: self.typed(path, interface, "MaxBitrate")?,
                    bandwidthMhz: self.optionalU32(path, interface, "Bandwidth")?,
                    nativeMode: self.typed(path, interface, "Mode")?,
                    nativeFlags: self.typed(path, interface, "Flags")?,
                    nativeWpaFlags: self.typed(path, interface, "WpaFlags")?,
                    nativeRsnFlags: self.typed(path, interface, "RsnFlags")?,
                });
            }
        }
        remaining(self.deadline)?;
        Ok(networkManagerAccessPointSnapshot {
            provider: "networkManager",
            nativeOwner: self.owner.as_str().to_owned(),
            records,
            truncated,
        })
    }
    fn links(&mut self, maxRecords: usize) -> io::Result<networkManagerWifiLinkSnapshot> {
        let mut links = Vec::new();
        let mut truncated = false;
        for path in self.devicePaths()? {
            let path = path.as_str();
            let device = "org.freedesktop.NetworkManager.Device";
            let wireless = "org.freedesktop.NetworkManager.Device.Wireless";
            if self.typed::<u32>(path, device, "DeviceType")? != 2 {
                continue;
            }
            if links.len() == maxRecords {
                truncated = true;
                break;
            }
            let nativeInterfaceName = self.typed::<String>(path, device, "Interface")?;
            validateName(&nativeInterfaceName)?;
            let active: OwnedObjectPath = self.typed(path, wireless, "ActiveAccessPoint")?;
            if active.as_str().len() > 1024 {
                return Err(invalid("Active AP path exceeds limit"));
            }
            links.push(networkManagerWifiLink {
                nativeDevicePath: path.to_owned(),
                nativeInterfaceName,
                activeAccessPointPath: (active.as_str() != "/").then(|| active.as_str().to_owned()),
                nativeState: self.typed(path, device, "State")?,
                nativeMode: self.typed(path, wireless, "Mode")?,
                bitrateKbps: self.typed(path, wireless, "Bitrate")?,
            });
        }
        remaining(self.deadline)?;
        Ok(networkManagerWifiLinkSnapshot {
            nativeOwner: self.owner.as_str().to_owned(),
            links,
            truncated,
        })
    }
    fn devices(&mut self, maxRecords: usize) -> io::Result<networkManagerWifiSnapshot> {
        let mut devices = Vec::new();
        let mut truncated = false;
        for path in self.devicePaths()? {
            let path = path.as_str();
            let device = "org.freedesktop.NetworkManager.Device";
            let wireless = "org.freedesktop.NetworkManager.Device.Wireless";
            if self.typed::<u32>(path, device, "DeviceType")? != 2 {
                continue;
            }
            if devices.len() == maxRecords {
                truncated = true;
                break;
            }
            let nativeInterfaceName = self.typed::<String>(path, device, "Interface")?;
            validateName(&nativeInterfaceName)?;
            let lastScanBootMs = self.typed::<i64>(path, wireless, "LastScan")?;
            if lastScanBootMs < -1 {
                return Err(invalid("Invalid NetworkManager scan timestamp"));
            }
            devices.push(networkManagerWifiDevice {
                nativeObjectPath: path.to_owned(),
                nativeInterfaceName,
                nativeState: self.typed(path, device, "State")?,
                managed: self.typed(path, device, "Managed")?,
                nativeMode: self.typed(path, wireless, "Mode")?,
                bitrateKbps: self.typed(path, wireless, "Bitrate")?,
                nativeCapabilities: self.typed(path, wireless, "WirelessCapabilities")?,
                lastScanBootMs,
            });
        }
        remaining(self.deadline)?;
        Ok(networkManagerWifiSnapshot {
            provider: "networkManager",
            nativeOwner: self.owner.as_str().to_owned(),
            devices,
            truncated,
        })
    }
}
fn validateName(name: &str) -> io::Result<()> {
    if name.is_empty() || name.len() > 255 || name.chars().any(char::is_control) {
        return Err(invalid("Invalid NetworkManager escaped interface name"));
    }
    Ok(())
}
fn validatePaths(paths: &[OwnedObjectPath]) -> io::Result<()> {
    if paths.len() > 4096 {
        return Err(invalid("NetworkManager path count exceeds 4096"));
    }
    let mut seen = HashSet::new();
    for path in paths {
        let path = path.as_str();
        if path == "/" || path.len() > 1024 || !seen.insert(path) {
            return Err(invalid("Invalid or duplicate NetworkManager device path"));
        }
    }
    Ok(())
}
pub(crate) fn readRadio(deadline: Instant) -> io::Result<networkManagerRadioState> {
    reader::connect(deadline)?.radio()
}
pub(crate) fn listDevices(
    deadline: Instant,
    maxRecords: usize,
) -> io::Result<networkManagerWifiSnapshot> {
    reader::connect(deadline)?.devices(maxRecords)
}

fn decodeBssid(value: &str) -> io::Result<Option<[u8; 6]>> {
    if value.is_empty() {
        return Ok(None);
    }
    if value.len() != 17 || !value.is_ascii() {
        return Err(invalid("Invalid cached BSSID format"));
    }
    let mut address = [0; 6];
    let parts: Vec<_> = value.split(':').collect();
    if parts.len() != 6 {
        return Err(invalid("Invalid cached BSSID components"));
    }
    for (output, part) in address.iter_mut().zip(parts) {
        if part.len() != 2 || !part.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(invalid("Invalid cached BSSID component"));
        }
        *output = u8::from_str_radix(part, 16).map_err(|_| invalid("Invalid cached BSSID byte"))?;
    }
    Ok(Some(address))
}
pub(super) fn queryError(error: &io::Error) -> networkManagerQueryError {
    let mut detail = networkManagerQueryError {
        nativeErrorName: None,
        nativeOsError: error.raw_os_error(),
    };
    let mut source: Option<&(dyn std::error::Error + 'static)> =
        error.get_ref().map(|inner| inner as _);
    for _ in 0..8 {
        let Some(current) = source else {
            break;
        };
        if let Some(native) = current.downcast_ref::<zbus::Error>() {
            if let zbus::Error::MethodError(name, _, _) = native {
                detail.nativeErrorName = Some(name.as_str().to_owned());
                break;
            }
        }
        if let Some(native) = current.downcast_ref::<zbus::fdo::Error>() {
            if let zbus::fdo::Error::ZBus(inner) = native {
                source = Some(inner);
                continue;
            }
            detail.nativeErrorName = Some(zbus::DBusError::name(native).as_str().to_owned());
            break;
        }
        if let Some(native) = current.downcast_ref::<io::Error>() {
            detail.nativeOsError = native.raw_os_error().or(detail.nativeOsError);
        }
        // zbus wraps native I/O in Arc, whose error source skips the inner io::Error itself.
        if let Some(zbus::Error::InputOutput(native)) = current.downcast_ref::<zbus::Error>() {
            detail.nativeOsError = native.raw_os_error().or(detail.nativeOsError);
        }
        source = current.source();
    }
    detail
}
fn cachedError(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), queryError(&error))
}
pub(crate) fn listAccessPoints(
    deadline: Instant,
    maxRecords: usize,
) -> io::Result<networkManagerAccessPointSnapshot> {
    reader::connect(deadline)
        .and_then(|mut reader| reader.accessPoints(maxRecords))
        .map_err(cachedError)
}

#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn independentRadioFlagsAndStrictTypes() {
        for software in [false, true] {
            for hardware in [false, true] {
                let state = decodeRadio(software.into(), hardware.into()).unwrap();
                assert_eq!(state.softwareEnabled, software);
                assert_eq!(state.hardwareEnabled, hardware);
            }
        }
        assert_eq!(
            decodeRadio(1u32.into(), true.into()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            decodeRadio(false.into(), 0u32.into()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}

#[cfg(test)]
#[path = "../../../tests/support/wifi.rs"]
mod busChecks;

pub(crate) fn listLinks(
    deadline: Instant,
    maxRecords: usize,
) -> io::Result<networkManagerWifiLinkSnapshot> {
    reader::connect(deadline)
        .and_then(|mut reader| reader.links(maxRecords))
        .map_err(cachedError)
}

#[cfg(feature = "wifiScan")]
fn scanFailure(error: io::Error, submissionAttempted: bool) -> io::Error {
    io::Error::new(
        error.kind(),
        crate::system::wifi::networkManagerScanError {
            submissionAttempted,
            cause: queryError(&error),
        },
    )
}
#[cfg(feature = "wifiScan")]
impl reader {
    fn requestScan(
        &mut self,
        nativeOwner: &str,
        nativeDevicePath: &str,
        submissionAttempted: &mut bool,
    ) -> io::Result<crate::system::wifi::networkManagerScanReceipt> {
        if self.owner.as_str() != nativeOwner {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Scan target owner has changed",
            ));
        }
        let wireless = "org.freedesktop.NetworkManager.Device.Wireless";
        if self.typed::<u32>(
            nativeDevicePath,
            "org.freedesktop.NetworkManager.Device",
            "DeviceType",
        )? != 2
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Scan target is not an ordinary Wi-Fi device",
            ));
        }
        let previousLastScanBootMs: i64 = self.typed(nativeDevicePath, wireless, "LastScan")?;
        if previousLastScanBootMs < -1 {
            return Err(invalid("Invalid NetworkManager scan timestamp"));
        }
        remaining(self.deadline)?;
        let options = std::collections::HashMap::<&str, zbus::zvariant::Value<'_>>::new();
        *submissionAttempted = true;
        let result = self.connection.call_method(
            Some(self.owner.as_str()),
            nativeDevicePath,
            Some(wireless),
            "RequestScan",
            &(options,),
        );
        let message = self.reply(result, 4096)?;
        message
            .body()
            .deserialize::<()>()
            .map_err(io::Error::other)?;
        remaining(self.deadline)?;
        Ok(crate::system::wifi::networkManagerScanReceipt {
            nativeOwner: self.owner.as_str().to_owned(),
            nativeDevicePath: nativeDevicePath.to_owned(),
            previousLastScanBootMs,
        })
    }
}
#[cfg(feature = "wifiScan")]
pub(crate) fn requestScan(
    deadline: Instant,
    nativeOwner: &str,
    nativeDevicePath: &str,
) -> io::Result<crate::system::wifi::networkManagerScanReceipt> {
    let mut attempted = false;
    let result = (|| {
        validateScanTarget(nativeOwner, nativeDevicePath)?;
        let mut reader = reader::connect(deadline)?;
        reader.requestScan(nativeOwner, nativeDevicePath, &mut attempted)
    })();
    result.map_err(|error| scanFailure(error, attempted))
}

#[cfg(feature = "wifiScan")]
pub(super) fn validateScanTarget(nativeOwner: &str, nativeDevicePath: &str) -> io::Result<()> {
    if nativeOwner.len() > 255 || nativeDevicePath.len() > 1024 || nativeDevicePath == "/" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid scan target size or root path",
        ));
    }
    zbus::names::UniqueName::try_from(nativeOwner)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Invalid scan target owner"))?;
    zbus::zvariant::ObjectPath::try_from(nativeDevicePath)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Invalid scan target path"))?;
    Ok(())
}
