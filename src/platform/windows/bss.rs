//! Checked native layout decoding; no packet/security interpretation or native calls.
#![allow(non_snake_case)]
use super::invalid;
use crate::system::wifi::windowsBssRecord;
use std::{
    io,
    mem::{offset_of, size_of},
};
use windows_sys::Win32::NetworkManagement::WiFi::{
    DOT11_SSID, WLAN_BSS_ENTRY, WLAN_BSS_LIST, WLAN_RATE_SET,
};
#[allow(non_upper_case_globals)]
fn bytesAt<const byteCount: usize>(bytes: &[u8], offset: usize) -> io::Result<[u8; byteCount]> {
    let end = offset
        .checked_add(byteCount)
        .ok_or_else(|| invalid("Native BSS offset overflow"))?;
    bytes
        .get(offset..end)
        .and_then(|value| value.try_into().ok())
        .ok_or_else(|| invalid("Truncated native BSS field"))
}
pub(super) fn decode(
    bytes: &[u8],
    nativeInterfaceGuid: &str,
    maxRecords: usize,
) -> io::Result<(Vec<windowsBssRecord>, bool)> {
    let header = offset_of!(WLAN_BSS_LIST, wlanBssEntries);
    if bytes.len() < header || bytes.len() > 16 * 1024 * 1024 {
        return Err(invalid("Invalid native BSS table byte size"));
    }
    let total =
        u32::from_le_bytes(bytesAt(bytes, offset_of!(WLAN_BSS_LIST, dwTotalSize))?) as usize;
    let count =
        u32::from_le_bytes(bytesAt(bytes, offset_of!(WLAN_BSS_LIST, dwNumberOfItems))?) as usize;
    let fixedEnd = count
        .checked_mul(size_of::<WLAN_BSS_ENTRY>())
        .and_then(|value| header.checked_add(value))
        .ok_or_else(|| invalid("Native BSS table size overflow"))?;
    if total != bytes.len() || count > 4096 || fixedEnd > total || maxRecords > 1024 {
        return Err(invalid("Invalid native BSS table length or count"));
    }
    let mut records = Vec::with_capacity(count.min(maxRecords));
    for index in 0..count.min(maxRecords) {
        let start = header + index * size_of::<WLAN_BSS_ENTRY>();
        // Decode fields by ABI offset: native BOOLEAN bytes need not be valid Rust bools.
        let u32Field = |offset| bytesAt(bytes, start + offset).map(u32::from_le_bytes);
        let i32Field = |offset| bytesAt(bytes, start + offset).map(i32::from_le_bytes);
        let u16Field = |offset| bytesAt(bytes, start + offset).map(u16::from_le_bytes);
        let u64Field = |offset| bytesAt(bytes, start + offset).map(u64::from_le_bytes);
        let ssidStart = start + offset_of!(WLAN_BSS_ENTRY, dot11Ssid);
        let ssidLength = u32::from_le_bytes(bytesAt(
            bytes,
            ssidStart + offset_of!(DOT11_SSID, uSSIDLength),
        )?) as usize;
        if ssidLength > 32 {
            return Err(invalid("Native BSS SSID exceeds storage"));
        }
        let ssidData = ssidStart + offset_of!(DOT11_SSID, ucSSID);
        let ssid = bytes
            .get(ssidData..ssidData + ssidLength)
            .ok_or_else(|| invalid("Truncated native BSS SSID"))?
            .to_vec();
        let signalQualityPercent = u32Field(offset_of!(WLAN_BSS_ENTRY, uLinkQuality))?;
        if signalQualityPercent > 100 {
            return Err(invalid("Invalid native BSS link quality"));
        }
        let ieOffset = u32Field(offset_of!(WLAN_BSS_ENTRY, ulIeOffset))? as usize;
        let ieSize = u32Field(offset_of!(WLAN_BSS_ENTRY, ulIeSize))? as usize;
        let informationElements = if ieSize == 0 {
            Vec::new()
        } else {
            let begin = start
                .checked_add(ieOffset)
                .ok_or_else(|| invalid("Native BSS IE offset overflow"))?;
            let end = begin
                .checked_add(ieSize)
                .ok_or_else(|| invalid("Native BSS IE length overflow"))?;
            if ieSize > 2324 || begin < fixedEnd || end > total {
                return Err(invalid(
                    "Native BSS IE data overlaps fixed records or exceeds bounds",
                ));
            }
            bytes[begin..end].to_vec()
        };
        let nativeRateSetLength = u32Field(
            offset_of!(WLAN_BSS_ENTRY, wlanRateSet) + offset_of!(WLAN_RATE_SET, uRateSetLength),
        )?;
        if nativeRateSetLength > 252 {
            return Err(invalid("Native BSS rate-set length exceeds storage"));
        }
        // shortcut: rate payload is omitted until byte/count semantics are verified on Windows hardware.
        records.push(windowsBssRecord {
            nativeInterfaceGuid: nativeInterfaceGuid.to_owned(),
            ssid,
            bssid: bytesAt(bytes, start + offset_of!(WLAN_BSS_ENTRY, dot11Bssid))?,
            nativePhyId: u32Field(offset_of!(WLAN_BSS_ENTRY, uPhyId))?,
            nativeBssType: i32Field(offset_of!(WLAN_BSS_ENTRY, dot11BssType))?,
            nativePhyType: i32Field(offset_of!(WLAN_BSS_ENTRY, dot11BssPhyType))?,
            rssiDbm: i32Field(offset_of!(WLAN_BSS_ENTRY, lRssi))?,
            signalQualityPercent,
            nativeInRegDomain: bytesAt::<1>(
                bytes,
                start + offset_of!(WLAN_BSS_ENTRY, bInRegDomain),
            )?[0],
            beaconPeriodTu: u16Field(offset_of!(WLAN_BSS_ENTRY, usBeaconPeriod))?,
            nativeBeaconTimestamp: u64Field(offset_of!(WLAN_BSS_ENTRY, ullTimestamp))?,
            hostTimestampFiletime100ns: u64Field(offset_of!(WLAN_BSS_ENTRY, ullHostTimestamp))?,
            nativeCapabilityInformation: u16Field(offset_of!(
                WLAN_BSS_ENTRY,
                usCapabilityInformation
            ))?,
            nativeCenterFrequencyKhz: u32Field(offset_of!(WLAN_BSS_ENTRY, ulChCenterFrequency))?,
            nativeRateSetLength,
            informationElements,
        });
    }
    Ok((records, count > maxRecords))
}

#[cfg(test)]
#[path = "../../../tests/support/windows-bss.rs"]
mod checks;
