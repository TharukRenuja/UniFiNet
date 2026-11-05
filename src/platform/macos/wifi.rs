//! CoreWLAN client-vended radio inspection and explicit sensitive cache queries; no scan/control.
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
fn chargeData(length: usize, limit: usize, copiedBytes: &mut usize) -> io::Result<()> {
    let total = copiedBytes
        .checked_add(length)
        .ok_or_else(|| invalid("CoreWLAN copied-data size overflow"))?;
    if length > limit || total > 16 * 1024 * 1024 {
        return Err(invalid("CoreWLAN copied-data limit exceeded"));
    }
    *copiedBytes = total;
    Ok(())
}
fn cachedCount(count: usize, remainingRecords: usize) -> io::Result<(usize, bool)> {
    if count > 4096 {
        return Err(invalid("CoreWLAN cache count exceeds 4096"));
    }
    Ok((count.min(remainingRecords), count > remainingRecords))
}
fn decodeBssid(units: Option<&[u16]>) -> io::Result<Option<[u8; 6]>> {
    let Some(units) = units else {
        return Ok(None);
    };
    if units.len() != 17 {
        return Err(invalid("Invalid CoreWLAN BSSID length"));
    }
    let mut address = [0; 6];
    for (index, byte) in address.iter_mut().enumerate() {
        let offset = index * 3;
        let digit =
            |unit: u16| char::from_u32(u32::from(unit)).and_then(|value| value.to_digit(16));
        let high = digit(units[offset]).ok_or_else(|| invalid("Invalid CoreWLAN BSSID digit"))?;
        let low =
            digit(units[offset + 1]).ok_or_else(|| invalid("Invalid CoreWLAN BSSID digit"))?;
        if index < 5 && units[offset + 2] != u16::from(b':') {
            return Err(invalid("Invalid CoreWLAN BSSID separator"));
        }
        *byte = ((high << 4) | low) as u8;
    }
    Ok(Some(address))
}
fn canReadIes(ssid: Option<&[u8]>, bssid: Option<[u8; 6]>) -> bool {
    ssid.is_some_and(|value| !value.is_empty()) && bssid.is_some_and(|value| value != [0; 6])
}
#[cfg(target_os = "macos")]
fn copyUnits(value: &objc2_foundation::NSString, limit: usize) -> io::Result<Vec<u16>> {
    let length = value.length();
    if length > limit {
        return Err(invalid("CoreWLAN string exceeds copy bound"));
    }
    Ok((0..length)
        .map(|index| value.characterAtIndex(index))
        .collect())
}
#[cfg(target_os = "macos")]
fn copyData(
    value: Option<&objc2_foundation::NSData>,
    limit: usize,
    copiedBytes: &mut usize,
) -> io::Result<Option<Vec<u8>>> {
    let Some(value) = value else {
        return Ok(None);
    };
    let length = value.length();
    chargeData(length, limit, copiedBytes)?;
    let mut bytes = vec![0; length];
    if length != 0 {
        let pointer = std::ptr::NonNull::new(bytes.as_mut_ptr().cast())
            .ok_or_else(|| invalid("Invalid CoreWLAN copy buffer"))?;
        // Copy exactly the checked length, avoiding a second unbounded NSData length read.
        unsafe {
            value.getBytes_length(pointer, length);
        }
    }
    Ok(Some(bytes))
}
#[cfg(target_os = "macos")]
fn copyNetwork(
    network: &objc2_core_wlan::CWNetwork,
    interfaceName: &str,
    deadline: std::time::Instant,
    copiedBytes: &mut usize,
) -> io::Result<crate::system::wifi::macosWifiNetwork> {
    use crate::system::{
        timeout::remaining,
        wifi::{macosWifiChannel, macosWifiNetwork},
    };
    remaining(deadline)?;
    let nativeSsid = unsafe { network.ssidData() };
    remaining(deadline)?;
    let ssid = copyData(nativeSsid.as_deref(), 32, copiedBytes)?;
    let nativeBssid = unsafe { network.bssid() };
    remaining(deadline)?;
    let bssidUnits = nativeBssid
        .as_ref()
        .map(|value| copyUnits(value, 17))
        .transpose()?;
    let bssid = decodeBssid(bssidUnits.as_deref())?;
    // shortcut: withhold alternate identity-bearing data until effective access and revocation are verified.
    let informationElementsWithheld = !canReadIes(ssid.as_deref(), bssid);
    let informationElements = if informationElementsWithheld {
        None
    } else {
        let nativeIe = unsafe { network.informationElementData() };
        remaining(deadline)?;
        copyData(nativeIe.as_deref(), 65536, copiedBytes)?
    };
    let nativeChannel = unsafe { network.wlanChannel() };
    remaining(deadline)?;
    let channel = nativeChannel.map(|value| macosWifiChannel {
        nativeNumber: unsafe { value.channelNumber() } as i64,
        nativeBand: unsafe { value.channelBand() }.0 as i64,
        nativeWidth: unsafe { value.channelWidth() }.0 as i64,
    });
    remaining(deadline)?;
    let rssiDbm = unsafe { network.rssiValue() } as i64;
    let noiseDbm = unsafe { network.noiseMeasurement() } as i64;
    remaining(deadline)?;
    let beaconIntervalMs = unsafe { network.beaconInterval() } as i64;
    let reportedIbss = unsafe { network.ibss() };
    remaining(deadline)?;
    Ok(macosWifiNetwork {
        interfaceName: interfaceName.to_owned(),
        ssid,
        bssid,
        channel,
        rssiDbm,
        noiseDbm,
        beaconIntervalMs,
        reportedIbss,
        informationElements,
        informationElementsWithheld,
    })
}
#[cfg(target_os = "macos")]
pub(crate) fn listCache(
    deadline: std::time::Instant,
    maxRecords: usize,
) -> io::Result<crate::system::wifi::macosWifiCacheSnapshot> {
    use crate::system::{timeout::remaining, wifi::macosWifiCacheSnapshot};
    use objc2::rc::autoreleasepool;
    remaining(deadline)?;
    autoreleasepool(|_| {
        let native = nativeInterfaces(deadline)?;
        let count = interfaceCount(native.count())?;
        let mut seen = std::collections::HashSet::new();
        let mut records = Vec::new();
        let mut copiedBytes = 0usize;
        let mut truncated = false;
        for index in 0..count {
            remaining(deadline)?;
            let interface = native.objectAtIndex(index);
            let name = unsafe { interface.interfaceName() }
                .ok_or_else(|| invalid("CoreWLAN returned no interface name"))?;
            let interfaceName = decodeName(&copyUnits(&name, 255)?)?;
            if !seen.insert(interfaceName.clone()) {
                return Err(invalid("Duplicate CoreWLAN interface name"));
            }
            let cache = unsafe { interface.cachedScanResults() }.ok_or_else(|| {
                io::Error::other("CoreWLAN cache query failed without a native error code")
            })?;
            remaining(deadline)?;
            let (take, more) = cachedCount(cache.count(), maxRecords - records.len())?;
            for network in cache.iter().take(take) {
                records.push(copyNetwork(
                    &network,
                    &interfaceName,
                    deadline,
                    &mut copiedBytes,
                )?);
            }
            if more {
                truncated = true;
                break;
            }
        }
        remaining(deadline)?;
        Ok(macosWifiCacheSnapshot { records, truncated })
    })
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
    remaining(deadline)?;
    autoreleasepool(|_| {
        let native = nativeInterfaces(deadline)?;
        let count = interfaceCount(native.count())?;
        let mut interfaces: Vec<macosWifiInterface> = Vec::with_capacity(count);
        for index in 0..count {
            remaining(deadline)?;
            let interface = native.objectAtIndex(index);
            let name = unsafe { interface.interfaceName() }
                .ok_or_else(|| invalid("CoreWLAN returned no interface name"))?;
            let interfaceName = decodeName(&copyUnits(&name, 255)?)?;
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

#[cfg(test)]
#[path = "../../../tests/support/macos-wifi.rs"]
mod cacheChecks;

fn validateRate(rate: f64) -> io::Result<f64> {
    if !rate.is_finite() || rate < 0.0 {
        return Err(invalid("Invalid CoreWLAN transmit rate"));
    }
    Ok(rate)
}
#[cfg(target_os = "macos")]
pub(crate) fn listLinks(
    deadline: std::time::Instant,
    maxRecords: usize,
) -> io::Result<crate::system::wifi::macosWifiLinkSnapshot> {
    use crate::system::{
        timeout::remaining,
        wifi::{macosWifiChannel, macosWifiLink, macosWifiLinkSnapshot},
    };
    use objc2::rc::autoreleasepool;
    remaining(deadline)?;
    autoreleasepool(|_| {
        let native = nativeInterfaces(deadline)?;
        let count = interfaceCount(native.count())?;
        let mut links = Vec::with_capacity(count.min(maxRecords));
        let mut seen = std::collections::HashSet::new();
        let mut copiedBytes = 0usize;
        for index in 0..count.min(maxRecords) {
            remaining(deadline)?;
            let interface = native.objectAtIndex(index);
            let name = unsafe { interface.interfaceName() }
                .ok_or_else(|| invalid("CoreWLAN returned no interface name"))?;
            let interfaceName = decodeName(&copyUnits(&name, 255)?)?;
            if !seen.insert(interfaceName.clone()) {
                return Err(invalid("Duplicate CoreWLAN interface name"));
            }
            remaining(deadline)?;
            let nativeSsid = unsafe { interface.ssidData() };
            remaining(deadline)?;
            let ssid = copyData(nativeSsid.as_deref(), 32, &mut copiedBytes)?;
            let nativeBssid = unsafe { interface.bssid() };
            remaining(deadline)?;
            let bssidUnits = nativeBssid
                .as_ref()
                .map(|value| copyUnits(value, 17))
                .transpose()?;
            let bssid = decodeBssid(bssidUnits.as_deref())?;
            let nativeChannel = unsafe { interface.wlanChannel() };
            remaining(deadline)?;
            let channel = nativeChannel.map(|value| macosWifiChannel {
                nativeNumber: unsafe { value.channelNumber() } as i64,
                nativeBand: unsafe { value.channelBand() }.0 as i64,
                nativeWidth: unsafe { value.channelWidth() }.0 as i64,
            });
            let power = powerState(unsafe { interface.powerOn() });
            let reportedServiceActive = unsafe { interface.serviceActive() };
            remaining(deadline)?;
            let nativeMode = unsafe { interface.interfaceMode() }.0 as i64;
            let nativePhyMode = unsafe { interface.activePHYMode() }.0 as i64;
            let nativeSecurity = unsafe { interface.security() }.0 as i64;
            remaining(deadline)?;
            let rssiDbm = unsafe { interface.rssiValue() } as i64;
            let noiseDbm = unsafe { interface.noiseMeasurement() } as i64;
            let transmitRateMbps = validateRate(unsafe { interface.transmitRate() })?;
            remaining(deadline)?;
            links.push(macosWifiLink {
                interfaceName,
                power,
                reportedServiceActive,
                nativeMode,
                nativePhyMode,
                nativeSecurity,
                ssid,
                bssid,
                channel,
                rssiDbm,
                noiseDbm,
                transmitRateMbps,
            });
        }
        remaining(deadline)?;
        Ok(macosWifiLinkSnapshot {
            links,
            truncated: count > maxRecords,
        })
    })
}

#[cfg(target_os = "macos")]
fn nativeInterfaces(
    deadline: std::time::Instant,
) -> io::Result<objc2::rc::Retained<objc2_foundation::NSArray<objc2_core_wlan::CWInterface>>> {
    use crate::system::timeout::remaining;
    remaining(deadline)?;
    // Client-vended interfaces preserve Apple's sandbox contract for every reader.
    let client = unsafe { objc2_core_wlan::CWWiFiClient::sharedWiFiClient() };
    remaining(deadline)?;
    let native = unsafe { client.interfaces() }.ok_or_else(|| {
        io::Error::other("CoreWLAN interface query failed without a native error code")
    })?;
    remaining(deadline)?;
    Ok(native)
}

#[cfg(feature = "wifiScan")]
#[path = "scan.rs"]
mod scan;
#[cfg(all(target_os = "macos", feature = "wifiScan"))]
pub(crate) use scan::{requestScan, scanNetworks};

#[cfg(feature = "wifiControl")]
fn associationCandidate(
    request: &crate::control::wifi::macosAssociationRequest,
    ssid: Option<&[u8]>,
    bssid: Option<[u8; 6]>,
    supports: bool,
    alreadySelected: bool,
) -> io::Result<bool> {
    if ssid != Some(request.ssid.as_slice()) || bssid != Some(request.bssid) {
        return Ok(false);
    }
    if !supports {
        return Err(invalid("Native network security differs"));
    }
    if alreadySelected {
        return Err(invalid("Ambiguous native network"));
    }
    Ok(true)
}
#[cfg(all(test, feature = "wifiControl"))]
mod associationChecks {
    use super::*;
    #[test]
    fn refusesAmbiguityAndNeverMatchesMissingIdentity() {
        let request = crate::control::wifi::macosAssociationRequest {
            interfaceName: "en0".into(),
            ssid: vec![0, 255],
            bssid: [2, 1, 2, 3, 4, 5],
            security: crate::control::wifi::macosPersonalSecurity::open,
        };
        assert!(
            associationCandidate(
                &request,
                Some(&request.ssid),
                Some(request.bssid),
                true,
                false
            )
            .unwrap()
        );
        assert!(!associationCandidate(&request, None, Some(request.bssid), true, false).unwrap());
        assert!(!associationCandidate(&request, Some(&request.ssid), None, true, false).unwrap());
        assert!(
            !associationCandidate(
                &request,
                Some(b"different"),
                Some(request.bssid),
                true,
                false
            )
            .unwrap()
        );
        assert!(
            associationCandidate(
                &request,
                Some(&request.ssid),
                Some(request.bssid),
                false,
                false
            )
            .is_err()
        );
        assert!(
            associationCandidate(
                &request,
                Some(&request.ssid),
                Some(request.bssid),
                true,
                true
            )
            .is_err()
        );
    }
}
#[cfg(all(target_os = "macos", feature = "wifiControl"))]
pub(crate) fn associate(
    deadline: std::time::Instant,
    request: &crate::control::wifi::macosAssociationRequest,
    password: Option<&str>,
) -> io::Result<()> {
    use crate::{
        control::wifi::{finishMacosAssociation, macosPersonalSecurity},
        system::timeout::remaining,
    };
    use objc2_core_wlan::CWSecurity;
    let mut nativeDomain = None;
    let mut nativeCode = None;
    let mut attempted = false;
    let mut acknowledged = false;
    let result = objc2::rc::autoreleasepool(|_| {
        let interfaces = nativeInterfaces(deadline)?;
        let count = interfaceCount(interfaces.count())?;
        let mut selected = None;
        for index in 0..count {
            remaining(deadline)?;
            let interface = interfaces.objectAtIndex(index);
            let name = unsafe { interface.interfaceName() }
                .ok_or_else(|| invalid("Missing native interface name"))?;
            if decodeName(&copyUnits(&name, 255)?)? != request.interfaceName {
                continue;
            }
            if selected.is_some() {
                return Err(invalid("Ambiguous native interface"));
            }
            selected = Some(interface);
        }
        let interface = selected
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Native interface not found"))?;
        let cache = unsafe { interface.cachedScanResults() }
            .ok_or_else(|| io::Error::other("Native network cache unavailable"))?;
        if cache.count() > 4096 {
            return Err(invalid("Native network cache exceeds bound"));
        }
        let security = match request.security {
            macosPersonalSecurity::open => CWSecurity::None,
            macosPersonalSecurity::wpa2Personal => CWSecurity::WPA2Personal,
            macosPersonalSecurity::wpa3Personal => CWSecurity::WPA3Personal,
        };
        let mut selected = None;
        let mut copied = 0usize;
        for network in cache.iter() {
            remaining(deadline)?;
            let ssid = unsafe { network.ssidData() };
            let ssid = copyData(ssid.as_deref(), 32, &mut copied)?;
            let bssid = unsafe { network.bssid() };
            let units = bssid
                .as_ref()
                .map(|value| copyUnits(value, 17))
                .transpose()?;
            let bssid = decodeBssid(units.as_deref())?;
            if !associationCandidate(
                request,
                ssid.as_deref(),
                bssid,
                unsafe { network.supportsSecurity(security) },
                selected.is_some(),
            )? {
                continue;
            }
            selected = Some(network);
        }
        let network = selected.ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "Exact cached network unavailable")
        })?;
        let password = password.map(objc2_foundation::NSString::from_str);
        remaining(deadline)?;
        attempted = true;
        unsafe { interface.associateToNetwork_password_error(&network, password.as_deref()) }
            .map_err(|error| {
                // Do not export localized descriptions or userInfo containing credentials/identifiers.
                nativeCode = Some(error.code() as i64);
                let domain = error.domain();
                nativeDomain = copyUnits(&domain, 256)
                    .ok()
                    .and_then(|units| String::from_utf16(&units).ok());
                io::Error::other("Native association failed")
            })?;
        acknowledged = true;
        Ok(())
    });
    finishMacosAssociation(
        deadline,
        result,
        attempted,
        acknowledged,
        nativeDomain,
        nativeCode,
    )
}

#[cfg(all(target_os = "macos", feature = "wifiControl"))]
pub(crate) fn disassociate(
    deadline: std::time::Instant,
    name: &str,
) -> io::Result<crate::control::wifi::macosDisassociationReceipt> {
    use crate::{
        control::wifi::{finishMacosAssociation, macosDisassociationReceipt},
        system::timeout::remaining,
    };
    let mut attempted = false;
    let result = objc2::rc::autoreleasepool(|_| {
        let interfaces = nativeInterfaces(deadline)?;
        let count = interfaceCount(interfaces.count())?;
        let mut selected = None;
        for index in 0..count {
            remaining(deadline)?;
            let interface = interfaces.objectAtIndex(index);
            let nativeName = unsafe { interface.interfaceName() }
                .ok_or_else(|| invalid("Missing native interface name"))?;
            if decodeName(&copyUnits(&nativeName, 255)?)? != name {
                continue;
            }
            if selected.is_some() {
                return Err(invalid("Ambiguous native interface"));
            }
            selected = Some(interface);
        }
        let interface = selected
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Native interface missing"))?;
        remaining(deadline)?;
        attempted = true;
        unsafe {
            interface.disassociate();
        }
        Ok(())
    });
    // The native void method provides no success acknowledgement, even when it returns.
    finishMacosAssociation(deadline, result, attempted, false, None, None)?;
    Ok(macosDisassociationReceipt {
        nativeCallReturned: true,
    })
}

#[cfg(feature = "wifiControl")]
#[path = "connection.rs"]
mod connection;
#[cfg(all(target_os = "macos", feature = "wifiControl"))]
pub(crate) use connection::read as observeConnection;
