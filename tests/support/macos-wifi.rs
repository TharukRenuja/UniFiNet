//! Pure bounds/model checks plus Mac-only native Foundation copy fixtures.
use super::*;
use crate::system::wifi::{macosWifiCacheSnapshot, macosWifiChannel, macosWifiNetwork};
#[test]
fn cacheLimitsAndNilIdentityAreDistinct() {
    assert_eq!(cachedCount(0, 0).unwrap(), (0, false));
    assert_eq!(cachedCount(3, 2).unwrap(), (2, true));
    assert_eq!(cachedCount(2, 2).unwrap(), (2, false));
    assert_eq!(cachedCount(1, 0).unwrap(), (0, true));
    assert!(cachedCount(4097, 1).is_err());
    assert_eq!(decodeBssid(None).unwrap(), None);
    assert!(!canReadIes(None, Some([1; 6])));
    assert!(!canReadIes(Some(&[]), Some([1; 6])));
    assert!(!canReadIes(Some(b"name"), None));
    assert!(!canReadIes(Some(b"name"), Some([0; 6])));
    assert!(canReadIes(Some(b"name"), Some([1; 6])));
    for value in [
        "",
        "01-23-45-67-89-ab",
        "01:23:45:67:89:xx",
        "01:23:45:67:89:ab:cd",
        "0:23:45:67:89:ab",
    ] {
        assert!(decodeBssid(Some(&value.encode_utf16().collect::<Vec<_>>())).is_err());
    }
    assert_eq!(
        decodeBssid(Some(
            &"01:23:45:67:89:aB".encode_utf16().collect::<Vec<_>>()
        ))
        .unwrap(),
        Some([1, 35, 69, 103, 137, 171])
    );
    assert_eq!(
        decodeBssid(Some(
            &"00:00:00:00:00:00".encode_utf16().collect::<Vec<_>>()
        ))
        .unwrap(),
        Some([0; 6])
    );
    let mut used = 0;
    chargeData(32, 32, &mut used).unwrap();
    assert_eq!(used, 32);
    assert!(chargeData(33, 32, &mut used).is_err());
    assert_eq!(used, 32);
    used = 16 * 1024 * 1024;
    assert!(chargeData(1, 65536, &mut used).is_err());
    used = usize::MAX;
    assert!(chargeData(1, 65536, &mut used).is_err());
}
#[test]
fn cacheDebugRedactionAndRawNativeValues() {
    let mut record = macosWifiNetwork {
        interfaceName: "privateInterface".into(),
        ssid: Some(b"privateNetwork".to_vec()),
        bssid: Some([1, 2, 3, 4, 5, 6]),
        channel: Some(macosWifiChannel {
            nativeNumber: 0,
            nativeBand: 1234,
            nativeWidth: -1,
        }),
        rssiDbm: -77,
        noiseDbm: -99,
        beaconIntervalMs: 0,
        reportedIbss: false,
        informationElements: Some(b"privateIE".to_vec()),
        informationElementsWithheld: false,
    };
    let debug = format!("{record:?}");
    for private in ["privateInterface", "privateNetwork", "privateIE"] {
        assert!(!debug.contains(private));
    }
    record.ssid = None;
    let nil = record.clone();
    record.ssid = Some(vec![]);
    assert_ne!(nil, record);
    assert_eq!(record.channel.as_ref().unwrap().nativeBand, 1234);
    let snapshot = macosWifiCacheSnapshot {
        records: vec![record],
        truncated: false,
    };
    assert_eq!(
        format!("{snapshot:?}"),
        "macosWifiCacheSnapshot { recordCount: 1, truncated: false }"
    );
}
#[cfg(target_os = "macos")]
#[test]
fn nativeFoundationCopiesAreBoundedAndNonlossy() {
    use objc2::rc::autoreleasepool;
    use objc2_foundation::{NSData, NSString};
    autoreleasepool(|_| {
        let mut used = 0;
        assert_eq!(copyData(None, 32, &mut used).unwrap(), None);
        let empty = NSData::with_bytes(&[]);
        assert_eq!(copyData(Some(&empty), 32, &mut used).unwrap(), Some(vec![]));
        let raw = NSData::with_bytes(&[255, 0, 65]);
        assert_eq!(
            copyData(Some(&raw), 32, &mut used).unwrap(),
            Some(vec![255, 0, 65])
        );
        assert_eq!(used, 3);
        let oversized = NSData::with_bytes(&[0; 33]);
        assert!(copyData(Some(&oversized), 32, &mut used).is_err());
        assert_eq!(used, 3);
        let name = NSString::from_str("en0");
        assert_eq!(decodeName(&copyUnits(&name, 255).unwrap()).unwrap(), "en0");
        assert!(copyUnits(&name, 2).is_err());
        let other = NSString::from_str("en1");
        let set = objc2_foundation::NSSet::from_slice(&[&*name, &*other]);
        let (take, more) = cachedCount(set.count(), 1).unwrap();
        assert!(more);
        assert_eq!(set.iter().take(take).count(), 1);
        used = 16 * 1024 * 1024;
        assert!(copyData(Some(&raw), 32, &mut used).is_err());
    });
}

#[test]
fn currentLinkRateAndIdentitySemantics() {
    use crate::system::wifi::{macosWifiLink, macosWifiLinkSnapshot, wifiLinkSnapshot};
    for rate in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0] {
        assert!(validateRate(rate).is_err());
    }
    for rate in [0.0, -0.0, 123.75, f64::MAX] {
        assert_eq!(validateRate(rate).unwrap().to_bits(), rate.to_bits());
    }
    let mut link = macosWifiLink {
        interfaceName: "privateInterface".into(),
        power: macosWifiPower::offOrError,
        reportedServiceActive: false,
        nativeMode: -7,
        nativePhyMode: 999,
        nativeSecurity: 123,
        ssid: None,
        bssid: None,
        channel: None,
        rssiDbm: 0,
        noiseDbm: 0,
        transmitRateMbps: 0.0,
    };
    let unavailable = link.clone();
    link.ssid = Some(vec![]);
    link.bssid = Some([0; 6]);
    assert_ne!(link, unavailable);
    assert_eq!(link.nativePhyMode, 999);
    link.ssid = Some(b"privateNetwork".to_vec());
    link.bssid = Some([1, 2, 3, 4, 5, 6]);
    let debug = format!("{link:?}");
    for secret in ["privateInterface", "privateNetwork", "[1, 2, 3, 4, 5, 6]"] {
        assert!(!debug.contains(secret));
    }
    let snapshot = wifiLinkSnapshot::coreWlan(macosWifiLinkSnapshot {
        links: vec![link],
        truncated: true,
    });
    assert!(!format!("{snapshot:?}").contains("privateInterface"));
}
