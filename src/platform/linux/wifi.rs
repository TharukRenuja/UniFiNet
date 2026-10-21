#![allow(non_snake_case)]
use crate::system::{timeout::remaining, wifi::networkManagerRadioState};
use std::{io, time::Instant};
use zbus::{
    blocking::{connection::Builder, fdo::DBusProxy},
    names::BusName,
    zvariant::OwnedValue,
};

fn decodeRadio(software: OwnedValue, hardware: OwnedValue) -> io::Result<networkManagerRadioState> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "NetworkManager radio property is not boolean",
        )
    };
    Ok(networkManagerRadioState {
        provider: "networkManager",
        softwareEnabled: bool::try_from(software).map_err(|_| invalid())?,
        hardwareEnabled: bool::try_from(hardware).map_err(|_| invalid())?,
    })
}

pub(crate) fn readRadio(deadline: Instant) -> io::Result<networkManagerRadioState> {
    let connection = Builder::system()
        .map_err(io::Error::other)?
        .method_timeout(remaining(deadline)?)
        .build()
        .map_err(io::Error::other)?;
    let bus = DBusProxy::new(&connection).map_err(io::Error::other)?;
    remaining(deadline)?;
    let owner = bus
        .get_name_owner(
            BusName::try_from("org.freedesktop.NetworkManager").map_err(io::Error::other)?,
        )
        .map_err(io::Error::other)?;
    // Pin the existing owner and request only radio booleans, never sensitive GetAll data.
    let readProperty = |name: &str| -> io::Result<OwnedValue> {
        remaining(deadline)?;
        let message = connection
            .call_method(
                Some(owner.as_str()),
                "/org/freedesktop/NetworkManager",
                Some("org.freedesktop.DBus.Properties"),
                "Get",
                &("org.freedesktop.NetworkManager", name),
            )
            .map_err(io::Error::other)?;
        remaining(deadline)?;
        message.body().deserialize().map_err(io::Error::other)
    };
    decodeRadio(
        readProperty("WirelessEnabled")?,
        readProperty("WirelessHardwareEnabled")?,
    )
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
