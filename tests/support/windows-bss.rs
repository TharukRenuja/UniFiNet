//! Synthetic native-layout buffers; no Windows API calls or actual network identities.
use super::*;
use crate::system::wifi::windowsBssSnapshot;
fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
fn table(payloads: &[&[u8]]) -> Vec<u8> {
    let header = offset_of!(WLAN_BSS_LIST, wlanBssEntries);
    let fixedEnd = header + payloads.len() * size_of::<WLAN_BSS_ENTRY>();
    let total = fixedEnd + payloads.iter().map(|payload| payload.len()).sum::<usize>();
    let mut bytes = vec![0; total];
    put32(
        &mut bytes,
        offset_of!(WLAN_BSS_LIST, dwTotalSize),
        total as u32,
    );
    put32(
        &mut bytes,
        offset_of!(WLAN_BSS_LIST, dwNumberOfItems),
        payloads.len() as u32,
    );
    let mut next = fixedEnd;
    for (index, payload) in payloads.iter().enumerate() {
        let start = header + index * size_of::<WLAN_BSS_ENTRY>();
        let ssid = start + offset_of!(WLAN_BSS_ENTRY, dot11Ssid);
        put32(&mut bytes, ssid + offset_of!(DOT11_SSID, uSSIDLength), 3);
        let data = ssid + offset_of!(DOT11_SSID, ucSSID);
        bytes[data..data + 3].copy_from_slice(&[255, 0, 65]);
        put32(&mut bytes, start + offset_of!(WLAN_BSS_ENTRY, uPhyId), 7);
        let bssid = start + offset_of!(WLAN_BSS_ENTRY, dot11Bssid);
        bytes[bssid..bssid + 6].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
        put32(
            &mut bytes,
            start + offset_of!(WLAN_BSS_ENTRY, dot11BssType),
            (-1i32) as u32,
        );
        put32(
            &mut bytes,
            start + offset_of!(WLAN_BSS_ENTRY, dot11BssPhyType),
            999,
        );
        put32(
            &mut bytes,
            start + offset_of!(WLAN_BSS_ENTRY, lRssi),
            (-42i32) as u32,
        );
        put32(
            &mut bytes,
            start + offset_of!(WLAN_BSS_ENTRY, uLinkQuality),
            66,
        );
        bytes[start + offset_of!(WLAN_BSS_ENTRY, bInRegDomain)] = 2;
        let period = start + offset_of!(WLAN_BSS_ENTRY, usBeaconPeriod);
        bytes[period..period + 2].copy_from_slice(&100u16.to_le_bytes());
        let timestamp = start + offset_of!(WLAN_BSS_ENTRY, ullTimestamp);
        bytes[timestamp..timestamp + 8].copy_from_slice(&12345678901234u64.to_le_bytes());
        let timestamp = start + offset_of!(WLAN_BSS_ENTRY, ullHostTimestamp);
        bytes[timestamp..timestamp + 8].copy_from_slice(&0x1122334455667788u64.to_le_bytes());
        let capabilities = start + offset_of!(WLAN_BSS_ENTRY, usCapabilityInformation);
        bytes[capabilities..capabilities + 2].copy_from_slice(&0x8010u16.to_le_bytes());
        put32(
            &mut bytes,
            start + offset_of!(WLAN_BSS_ENTRY, ulChCenterFrequency),
            5_180_000,
        );
        put32(
            &mut bytes,
            start
                + offset_of!(WLAN_BSS_ENTRY, wlanRateSet)
                + offset_of!(WLAN_RATE_SET, uRateSetLength),
            12,
        );
        put32(
            &mut bytes,
            start + offset_of!(WLAN_BSS_ENTRY, ulIeOffset),
            (next - start) as u32,
        );
        put32(
            &mut bytes,
            start + offset_of!(WLAN_BSS_ENTRY, ulIeSize),
            payload.len() as u32,
        );
        bytes[next..next + payload.len()].copy_from_slice(payload);
        next += payload.len();
    }
    bytes
}
#[test]
fn nativeLayoutRawValuesAndEntryRelativeIeOffsets() {
    assert_eq!(size_of::<WLAN_BSS_ENTRY>(), 360);
    assert_eq!(offset_of!(WLAN_BSS_LIST, wlanBssEntries), 8);
    let bytes = table(&[b"privateInformationElement", &[1, 255, 0]]);
    let (records, truncated) = decode(&bytes, "privateInterfaceGuid", 2).unwrap();
    assert!(!truncated);
    assert_eq!(records.len(), 2);
    let row = &records[0];
    assert_eq!(row.ssid, vec![255, 0, 65]);
    assert_eq!(row.bssid, [1, 2, 3, 4, 5, 6]);
    assert_eq!(row.nativePhyId, 7);
    assert_eq!(row.nativeBssType, -1);
    assert_eq!(row.nativePhyType, 999);
    assert_eq!(row.rssiDbm, -42);
    assert_eq!(row.signalQualityPercent, 66);
    assert_eq!(row.nativeInRegDomain, 2);
    assert_eq!(row.beaconPeriodTu, 100);
    assert_eq!(row.nativeBeaconTimestamp, 12345678901234);
    assert_eq!(row.hostTimestampFiletime100ns, 0x1122334455667788);
    assert_eq!(row.nativeCapabilityInformation, 0x8010);
    assert_eq!(row.nativeCenterFrequencyKhz, 5_180_000);
    assert_eq!(row.nativeRateSetLength, 12);
    assert_eq!(row.informationElements, b"privateInformationElement");
    assert_eq!(records[1].informationElements, vec![1, 255, 0]);
    let debug = format!("{row:?}");
    assert!(!debug.contains("privateInterfaceGuid"));
    assert!(!debug.contains("privateInformationElement"));
    let snapshot = windowsBssSnapshot { records, truncated };
    assert_eq!(
        format!("{snapshot:?}"),
        "windowsBssSnapshot { recordCount: 2, truncated: false }"
    );
}
#[test]
fn malformedBssTablesAndIeRangesAreRejected() {
    let good = table(&[&[1, 2, 3]]);
    for length in 0..good.len() {
        assert!(decode(&good[..length], "guid", 1).is_err());
    }
    let start = offset_of!(WLAN_BSS_LIST, wlanBssEntries);
    for (offset, value) in [
        (offset_of!(WLAN_BSS_LIST, dwTotalSize), 0),
        (offset_of!(WLAN_BSS_LIST, dwNumberOfItems), 4097),
        (offset_of!(WLAN_BSS_LIST, dwNumberOfItems), 2),
        (
            start + offset_of!(WLAN_BSS_ENTRY, dot11Ssid) + offset_of!(DOT11_SSID, uSSIDLength),
            33,
        ),
        (start + offset_of!(WLAN_BSS_ENTRY, uLinkQuality), 101),
        (start + offset_of!(WLAN_BSS_ENTRY, ulIeOffset), u32::MAX),
        (start + offset_of!(WLAN_BSS_ENTRY, ulIeOffset), 0),
        (start + offset_of!(WLAN_BSS_ENTRY, ulIeSize), u32::MAX),
        (start + offset_of!(WLAN_BSS_ENTRY, ulIeSize), 2325),
        (
            start
                + offset_of!(WLAN_BSS_ENTRY, wlanRateSet)
                + offset_of!(WLAN_RATE_SET, uRateSetLength),
            253,
        ),
    ] {
        let mut bytes = good.clone();
        put32(&mut bytes, offset, value);
        assert_eq!(
            decode(&bytes, "guid", 1).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
    assert!(decode(&vec![0; 16 * 1024 * 1024 + 1], "guid", 1).is_err());
    assert!(decode(&good, "guid", 1025).is_err());
}
#[test]
fn zeroEmptyAndBoundedBssCopies() {
    let headerOnly = table(&[]);
    let (rows, more) = decode(&headerOnly, "guid", 0).unwrap();
    assert!(rows.is_empty());
    assert!(!more);
    let start = offset_of!(WLAN_BSS_LIST, wlanBssEntries);
    let mut bytes = table(&[&[], b"second"]);
    let ssid = start + offset_of!(WLAN_BSS_ENTRY, dot11Ssid);
    put32(&mut bytes, ssid + offset_of!(DOT11_SSID, uSSIDLength), 0);
    put32(
        &mut bytes,
        start + offset_of!(WLAN_BSS_ENTRY, ulIeOffset),
        u32::MAX,
    );
    let (rows, more) = decode(&bytes, "guid", 1).unwrap();
    assert!(more);
    assert!(rows[0].ssid.is_empty());
    assert!(rows[0].informationElements.is_empty());
    let (rows, more) = decode(&bytes, "guid", 0).unwrap();
    assert!(rows.is_empty());
    assert!(more);
    put32(&mut bytes, ssid + offset_of!(DOT11_SSID, uSSIDLength), 32);
    let (rows, _) = decode(&bytes, "guid", 1).unwrap();
    assert_eq!(rows[0].ssid.len(), 32);
    let second = start + size_of::<WLAN_BSS_ENTRY>();
    put32(
        &mut bytes,
        second + offset_of!(WLAN_BSS_ENTRY, dot11Ssid) + offset_of!(DOT11_SSID, uSSIDLength),
        33,
    );
    assert!(decode(&bytes, "guid", 1).unwrap().1);
    assert!(decode(&bytes, "guid", 2).is_err());
}
