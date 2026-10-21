//! Passive CoreWLAN client-vended interfaces; never reads SSIDs or calls scan/control APIs.
#![allow(non_snake_case)]
use crate::system::wifi::macosWifiPower;
use std::io;
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn interfaceCount(count: usize) -> io::Result<usize> {
    if count > 1024 {
        return Err(invalid("CoreWLAN interface count exceeds 1024"));
    }
    Ok(count)
}
fn decodeName(units: &[u16]) -> io::Result<String> {
    if units.is_empty() || units.len() > 255 {
        return Err(invalid("Invalid CoreWLAN interface name length"));
    }
    let name =
        String::from_utf16(units).map_err(|_| invalid("Invalid CoreWLAN interface name UTF-16"))?;
    if name.chars().any(char::is_control) {
        return Err(invalid("Invalid CoreWLAN interface name control character"));
    }
    Ok(name)
}
fn powerState(reportedOn: bool) -> macosWifiPower {
    if reportedOn {
        macosWifiPower::on
    } else {
        macosWifiPower::offOrError
    }
}
#[cfg(target_os = "macos")]
pub(crate) fn readRadio(
    deadline: std::time::Instant,
) -> io::Result<crate::system::wifi::wifiRadioSnapshot> {
    use crate::system::{
        timeout::remaining,
        wifi::{macosWifiInterface, wifiRadioSnapshot},
    };
    use objc2::rc::autoreleasepool;
    use objc2_core_wlan::CWWiFiClient;
    remaining(deadline)?;
    autoreleasepool(|_| {
        // Use Apple's shared client and client-vended interfaces for its sandbox contract.
        let client = unsafe { CWWiFiClient::sharedWiFiClient() };
        remaining(deadline)?;
        let native = unsafe { client.interfaces() }.ok_or_else(|| {
            io::Error::other("CoreWLAN interface query failed without a native error code")
        })?;
        remaining(deadline)?;
        let count = interfaceCount(native.count())?;
        let mut interfaces: Vec<macosWifiInterface> = Vec::with_capacity(count);
        for index in 0..count {
            remaining(deadline)?;
            let interface = native.objectAtIndex(index);
            let name = unsafe { interface.interfaceName() }
                .ok_or_else(|| invalid("CoreWLAN returned no interface name"))?;
            let length = name.length();
            if length == 0 || length > 255 {
                return Err(invalid("Invalid CoreWLAN interface name length"));
            }
            let units: Vec<u16> = (0..length)
                .map(|index| name.characterAtIndex(index))
                .collect();
            let interfaceName = decodeName(&units)?;
            if interfaces
                .iter()
                .any(|item| item.interfaceName == interfaceName)
            {
                return Err(invalid("Duplicate CoreWLAN interface name"));
            }
            let power = powerState(unsafe { interface.powerOn() });
            remaining(deadline)?;
            interfaces.push(macosWifiInterface {
                interfaceName,
                power,
            });
        }
        remaining(deadline)?;
        Ok(wifiRadioSnapshot::macosInterfaces { interfaces })
    })
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn falsePowerIsAmbiguousAndNamesAreChecked() {
        assert_eq!(powerState(true), macosWifiPower::on);
        assert_eq!(powerState(false), macosWifiPower::offOrError);
        assert_eq!(decodeName(&[101, 110, 48]).unwrap(), "en0");
        for name in [vec![], vec![0], vec![10], vec![0xd800], vec![97; 256]] {
            assert_eq!(
                decodeName(&name).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        assert_eq!(decodeName(&vec![97; 255]).unwrap().len(), 255);
        assert_eq!(interfaceCount(0).unwrap(), 0);
        assert_eq!(interfaceCount(1024).unwrap(), 1024);
        assert!(interfaceCount(1025).is_err());
    }
}
