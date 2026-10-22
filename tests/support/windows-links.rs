//! Synthetic Windows ABI fixtures; no native APIs or real identities.
use super::*;
fn put(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
fn fixture() -> Vec<u8> {
    let mut bytes = vec![0; size_of::<WLAN_CONNECTION_ATTRIBUTES>()];
    let profile = offset_of!(WLAN_CONNECTION_ATTRIBUTES, strProfileName);
    bytes[profile..profile + 512].fill(0xff); // No terminator/valid profile; this field must not be decoded.
    put(
        &mut bytes,
        offset_of!(WLAN_CONNECTION_ATTRIBUTES, isState),
        (-5i32) as u32,
    );
    put(
        &mut bytes,
        offset_of!(WLAN_CONNECTION_ATTRIBUTES, wlanConnectionMode),
        999,
    );
    let base = offset_of!(WLAN_CONNECTION_ATTRIBUTES, wlanAssociationAttributes);
    let ssid = base + offset_of!(WLAN_ASSOCIATION_ATTRIBUTES, dot11Ssid);
    put(&mut bytes, ssid + offset_of!(DOT11_SSID, uSSIDLength), 3);
    let start = ssid + offset_of!(DOT11_SSID, ucSSID);
    bytes[start..start + 3].copy_from_slice(&[255, 0, 65]);
    let bssid = base + offset_of!(WLAN_ASSOCIATION_ATTRIBUTES, dot11Bssid);
    bytes[bssid..bssid + 6].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
    for (offset, value) in [
        (offset_of!(WLAN_ASSOCIATION_ATTRIBUTES, dot11BssType), 123),
        (offset_of!(WLAN_ASSOCIATION_ATTRIBUTES, dot11PhyType), 456),
        (offset_of!(WLAN_ASSOCIATION_ATTRIBUTES, uDot11PhyIndex), 7),
        (
            offset_of!(WLAN_ASSOCIATION_ATTRIBUTES, wlanSignalQuality),
            100,
        ),
        (offset_of!(WLAN_ASSOCIATION_ATTRIBUTES, ulRxRate), 123456),
        (offset_of!(WLAN_ASSOCIATION_ATTRIBUTES, ulTxRate), 654321),
    ] {
        put(&mut bytes, base + offset, value);
    }
    let base = offset_of!(WLAN_CONNECTION_ATTRIBUTES, wlanSecurityAttributes);
    for (offset, value) in [
        (offset_of!(WLAN_SECURITY_ATTRIBUTES, bSecurityEnabled), 2),
        (
            offset_of!(WLAN_SECURITY_ATTRIBUTES, bOneXEnabled),
            (-1i32) as u32,
        ),
        (
            offset_of!(WLAN_SECURITY_ATTRIBUTES, dot11AuthAlgorithm),
            9999,
        ),
        (
            offset_of!(WLAN_SECURITY_ATTRIBUTES, dot11CipherAlgorithm),
            8888,
        ),
    ] {
        put(&mut bytes, base + offset, value);
    }
    bytes
}
#[test]
fn nativeFieldsUnknownsAndPrivateIdentityRemainExplicit() {
    assert_eq!(size_of::<WLAN_CONNECTION_ATTRIBUTES>(), 604);
    assert_eq!(
        offset_of!(WLAN_CONNECTION_ATTRIBUTES, wlanAssociationAttributes),
        520
    );
    assert_eq!(
        offset_of!(WLAN_CONNECTION_ATTRIBUTES, wlanSecurityAttributes),
        588
    );
    let record = decode(&fixture()).unwrap();
    assert_eq!(record.nativeState, -5);
    assert_eq!(record.nativeConnectionMode, 999);
    assert_eq!(record.ssid, [255, 0, 65]);
    assert_eq!(record.bssid, [1, 2, 3, 4, 5, 6]);
    assert_eq!(record.nativeBssType, 123);
    assert_eq!(record.nativePhyType, 456);
    assert_eq!(record.nativePhyIndex, 7);
    assert_eq!(record.signalQualityPercent, 100);
    assert_eq!((record.nativeRxRate, record.nativeTxRate), (123456, 654321));
    assert_eq!(
        (record.nativeSecurityEnabled, record.nativeOneXEnabled),
        (2, -1)
    );
    assert_eq!(
        (record.nativeAuthAlgorithm, record.nativeCipherAlgorithm),
        (9999, 8888)
    );
    let link = crate::system::wifi::windowsWifiLink {
        nativeInterfaceGuid: "privateGuid".into(),
        enumeratedState: 77,
        connection: Some(record),
    };
    let debug = format!("{link:?}");
    for secret in ["privateGuid", "255", "[1, 2, 3, 4, 5, 6]"] {
        assert!(!debug.contains(secret));
    }
    let snapshot = crate::system::wifi::windowsWifiLinkSnapshot {
        links: vec![link],
        truncated: true,
    };
    assert!(!format!("{snapshot:?}").contains("privateGuid"));
}
#[test]
fn malformedConnectionBuffersFailAndNoSsidTextConversionOccurs() {
    let bytes = fixture();
    for length in 0..bytes.len() {
        assert!(decode(&bytes[..length]).is_err());
    }
    assert!(decode(&vec![0; 1024 * 1024 + 1]).is_err());
    let base = offset_of!(WLAN_CONNECTION_ATTRIBUTES, wlanAssociationAttributes);
    for length in [0, 32, 33, u32::MAX] {
        let mut bytes = fixture();
        put(
            &mut bytes,
            base + offset_of!(WLAN_ASSOCIATION_ATTRIBUTES, dot11Ssid)
                + offset_of!(DOT11_SSID, uSSIDLength),
            length,
        );
        assert_eq!(decode(&bytes).is_ok(), length <= 32);
    }
    let mut bytes = fixture();
    put(
        &mut bytes,
        base + offset_of!(WLAN_ASSOCIATION_ATTRIBUTES, wlanSignalQuality),
        101,
    );
    assert!(decode(&bytes).is_err());
    let mut padded = fixture();
    padded.extend([0; 8]);
    assert!(decode(&padded).is_ok());
}

#[test]
fn onlyNativeInvalidStateOmitsAttributes() {
    assert!(queryHasAttributes(0).unwrap());
    assert!(!queryHasAttributes(windows_sys::Win32::Foundation::ERROR_INVALID_STATE).unwrap());
    for code in [5, 6, 87, 1062, 0x80000001] {
        assert_eq!(
            queryHasAttributes(code).unwrap_err().raw_os_error(),
            Some(code as i32)
        );
    }
}
