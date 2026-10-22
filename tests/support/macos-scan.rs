//! Pure scan bounds/error models; native Foundation category checks only on Mac.
use super::*;
use crate::system::wifi::{
    macosScanError, macosScanReceipt, macosWifiScanSnapshot, wifiScanReceipt,
};
#[test]
fn targetAndNativeResultCountBoundsAreExplicit() {
    for value in ["", "\0", "bad\nname", &"a".repeat(256)] {
        assert_eq!(
            validateTarget(value).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
    assert!(validateTarget(&"a".repeat(255)).is_ok());
    assert!(validateTarget(&"😀".repeat(100)).is_ok());
    assert!(validateTarget(&"😀".repeat(128)).is_err());
    assert_eq!(cachedCount(4096, 1024).unwrap(), (1024, true));
    assert!(cachedCount(4097, 1024).is_err());
}
#[test]
fn nativeCategoriesAndLateScanResultsRemainPrivateAndUncertain() {
    for attempted in [false, true] {
        for domain in [
            macosScanErrorDomain::coreWlan,
            macosScanErrorDomain::posix,
            macosScanErrorDomain::osStatus,
            macosScanErrorDomain::cocoa,
            macosScanErrorDomain::other,
        ] {
            let error = finish::<()>(
                Err(io::Error::other("privateNativeDescription")),
                Instant::now() + std::time::Duration::from_secs(1),
                attempted,
                Some((domain, -999)),
            )
            .unwrap_err();
            let detail = error
                .get_ref()
                .unwrap()
                .downcast_ref::<macosScanError>()
                .unwrap();
            assert_eq!(detail.nativeDomain, Some(domain));
            assert_eq!(detail.nativeCode, Some(-999));
            assert_eq!(detail.submissionAttempted, attempted);
            assert!(!format!("{error:?}").contains("privateNativeDescription"));
        }
    }
    let error = finish(
        Ok(macosScanReceipt {
            interfaceName: "privateInterface".into(),
            returnedNetworkCount: 0,
        }),
        Instant::now(),
        true,
        Some((macosScanErrorDomain::other, 123)),
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    let detail = error
        .get_ref()
        .unwrap()
        .downcast_ref::<macosScanError>()
        .unwrap();
    assert!(detail.submissionAttempted);
    assert_eq!(detail.nativeCode, Some(123));
    assert!(!format!("{error:?}").contains("privateInterface"));
    let receipt = wifiScanReceipt::coreWlan(macosScanReceipt {
        interfaceName: "privateInterface".into(),
        returnedNetworkCount: 0,
    });
    assert!(!format!("{receipt:?}").contains("privateInterface"));
    let snapshot = macosWifiScanSnapshot {
        receipt: macosScanReceipt {
            interfaceName: "privateInterface".into(),
            returnedNetworkCount: 0,
        },
        records: vec![],
        truncated: false,
    };
    assert!(!format!("{snapshot:?}").contains("privateInterface"));
}
#[cfg(target_os = "macos")]
#[test]
fn nativeDomainClassificationCopiesNoArbitraryDomainText() {
    use objc2_foundation::{
        NSCocoaErrorDomain, NSOSStatusErrorDomain, NSPOSIXErrorDomain, NSString,
    };
    objc2::rc::autoreleasepool(|_| {
        assert_eq!(
            classifyDomain(unsafe { objc2_core_wlan::CWErrorDomain }),
            macosScanErrorDomain::coreWlan
        );
        assert_eq!(
            classifyDomain(unsafe { NSPOSIXErrorDomain }),
            macosScanErrorDomain::posix
        );
        assert_eq!(
            classifyDomain(unsafe { NSOSStatusErrorDomain }),
            macosScanErrorDomain::osStatus
        );
        assert_eq!(
            classifyDomain(unsafe { NSCocoaErrorDomain }),
            macosScanErrorDomain::cocoa
        );
        assert_eq!(
            classifyDomain(&NSString::from_str("privateNetworkDomain")),
            macosScanErrorDomain::other
        );
    });
}
