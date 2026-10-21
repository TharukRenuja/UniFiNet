#![allow(non_snake_case, non_camel_case_types)]
use crate::system::{
    timeout::remaining,
    wifi::{networkManagerRadioState, networkManagerWifiDevice, networkManagerWifiSnapshot},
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
    fn devicePaths(&mut self) -> io::Result<Vec<OwnedObjectPath>> {
        remaining(self.deadline)?;
        let result = self.connection.call_method(
            Some(self.owner.as_str()),
            "/org/freedesktop/NetworkManager",
            Some("org.freedesktop.NetworkManager"),
            "GetDevices",
            &(),
        );
        let message = self.reply(result, 1024 * 1024)?;
        let paths: Vec<OwnedObjectPath> = message.body().deserialize().map_err(io::Error::other)?;
        validatePaths(&paths)?;
        Ok(paths)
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
        return Err(invalid("NetworkManager device count exceeds 4096"));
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
