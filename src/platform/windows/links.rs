//! Byte-wise public SDK layout decoder; ignores native profile-name storage.
#![allow(non_snake_case)]
use super::invalid;
use crate::system::wifi::windowsWifiConnection;
use std::{
    io,
    mem::{offset_of, size_of},
};
use windows_sys::Win32::NetworkManagement::WiFi::{
    DOT11_SSID, WLAN_ASSOCIATION_ATTRIBUTES, WLAN_CONNECTION_ATTRIBUTES, WLAN_SECURITY_ATTRIBUTES,
};
pub(super) fn decode(bytes: &[u8]) -> io::Result<windowsWifiConnection> {
    if bytes.len() < size_of::<WLAN_CONNECTION_ATTRIBUTES>() || bytes.len() > 1024 * 1024 {
        return Err(invalid("Invalid native Wi-Fi connection size"));
    }
    let u32Field = |offset: usize| -> io::Result<u32> {
        Ok(u32::from_le_bytes(
            bytes
                .get(offset..offset + 4)
                .ok_or_else(|| invalid("Truncated connection field"))?
                .try_into()
                .unwrap(),
        ))
    };
    let association = offset_of!(WLAN_CONNECTION_ATTRIBUTES, wlanAssociationAttributes);
    let security = offset_of!(WLAN_CONNECTION_ATTRIBUTES, wlanSecurityAttributes);
    let ssid = association + offset_of!(WLAN_ASSOCIATION_ATTRIBUTES, dot11Ssid);
    let ssidLength = u32Field(ssid + offset_of!(DOT11_SSID, uSSIDLength))? as usize;
    if ssidLength > 32 {
        return Err(invalid("Native connection SSID exceeds 32 bytes"));
    }
    let signalQualityPercent =
        u32Field(association + offset_of!(WLAN_ASSOCIATION_ATTRIBUTES, wlanSignalQuality))?;
    if signalQualityPercent > 100 {
        return Err(invalid("Invalid native connection quality"));
    }
    let ssidData = ssid + offset_of!(DOT11_SSID, ucSSID);
    let bssid = association + offset_of!(WLAN_ASSOCIATION_ATTRIBUTES, dot11Bssid);
    // shortcut: preserve native rate reports without unit conversion until Windows calibration.
    Ok(windowsWifiConnection {
        nativeState: u32Field(offset_of!(WLAN_CONNECTION_ATTRIBUTES, isState))? as i32,
        nativeConnectionMode: u32Field(offset_of!(WLAN_CONNECTION_ATTRIBUTES, wlanConnectionMode))?
            as i32,
        ssid: bytes[ssidData..ssidData + ssidLength].to_vec(),
        bssid: bytes[bssid..bssid + 6].try_into().unwrap(),
        nativeBssType: u32Field(
            association + offset_of!(WLAN_ASSOCIATION_ATTRIBUTES, dot11BssType),
        )? as i32,
        nativePhyType: u32Field(
            association + offset_of!(WLAN_ASSOCIATION_ATTRIBUTES, dot11PhyType),
        )? as i32,
        nativePhyIndex: u32Field(
            association + offset_of!(WLAN_ASSOCIATION_ATTRIBUTES, uDot11PhyIndex),
        )?,
        signalQualityPercent,
        nativeRxRate: u32Field(association + offset_of!(WLAN_ASSOCIATION_ATTRIBUTES, ulRxRate))?,
        nativeTxRate: u32Field(association + offset_of!(WLAN_ASSOCIATION_ATTRIBUTES, ulTxRate))?,
        nativeSecurityEnabled: u32Field(
            security + offset_of!(WLAN_SECURITY_ATTRIBUTES, bSecurityEnabled),
        )? as i32,
        nativeOneXEnabled: u32Field(security + offset_of!(WLAN_SECURITY_ATTRIBUTES, bOneXEnabled))?
            as i32,
        nativeAuthAlgorithm: u32Field(
            security + offset_of!(WLAN_SECURITY_ATTRIBUTES, dot11AuthAlgorithm),
        )? as i32,
        nativeCipherAlgorithm: u32Field(
            security + offset_of!(WLAN_SECURITY_ATTRIBUTES, dot11CipherAlgorithm),
        )? as i32,
    })
}
#[cfg(test)]
#[path = "../../../tests/support/windows-links.rs"]
mod checks;

pub(super) fn queryHasAttributes(status: u32) -> io::Result<bool> {
    match status {
        0 => Ok(true),
        windows_sys::Win32::Foundation::ERROR_INVALID_STATE => Ok(false),
        other => Err(io::Error::from_raw_os_error(other as i32)),
    }
}
