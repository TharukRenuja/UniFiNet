//! Pure target/error fixtures; no WlanScan or radio operation.
use super::*;
#[test]
fn nativeGuidFormatIsStrictAndCaseNormalizes() {
    let value = "01234567-89ab-cdef-0123-456789abcdef";
    assert_eq!(normalizeGuid(value).unwrap(), value);
    assert_eq!(normalizeGuid(&value.to_ascii_uppercase()).unwrap(), value);
    for invalid in [
        "".to_owned(),
        format!("{{{value}}}"),
        value.replace('-', ""),
        value.replace("ab", "a_"),
        format!("{value}\n"),
        "é".repeat(18),
        "0".repeat(36),
    ] {
        assert_eq!(
            normalizeGuid(&invalid).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
#[test]
fn errorsAndLateResultsRetainSubmissionUncertaintyAndNativeCode() {
    for attempted in [false, true] {
        for code in [5, 6, 87, 1062, 5023] {
            let error = finish(
                Err(io::Error::from_raw_os_error(code)),
                Instant::now() + std::time::Duration::from_secs(1),
                attempted,
            )
            .unwrap_err();
            let detail = error
                .get_ref()
                .unwrap()
                .downcast_ref::<windowsScanError>()
                .unwrap();
            assert_eq!(detail.nativeOsError, Some(code));
            assert_eq!(detail.submissionAttempted, attempted);
        }
    }
    let late = finish(
        Ok(windowsScanReceipt {
            nativeInterfaceGuid: "privateGuid".into(),
        }),
        Instant::now(),
        true,
    )
    .unwrap_err();
    assert_eq!(late.kind(), io::ErrorKind::TimedOut);
    let detail = late
        .get_ref()
        .unwrap()
        .downcast_ref::<windowsScanError>()
        .unwrap();
    assert!(detail.submissionAttempted);
    assert_eq!(detail.nativeOsError, None);
    assert!(!format!("{late:?}").contains("privateGuid"));
    let late = finish(Err(io::Error::from_raw_os_error(5)), Instant::now(), true).unwrap_err();
    assert_eq!(late.kind(), io::ErrorKind::TimedOut);
    assert_eq!(
        late.get_ref()
            .unwrap()
            .downcast_ref::<windowsScanError>()
            .unwrap()
            .nativeOsError,
        Some(5)
    );
    let receipt = finish(
        Ok(windowsScanReceipt {
            nativeInterfaceGuid: "privateGuid".into(),
        }),
        Instant::now() + std::time::Duration::from_secs(1),
        true,
    )
    .unwrap();
    assert_eq!(receipt.nativeInterfaceGuid, "privateGuid");
    assert!(!format!("{receipt:?}").contains("privateGuid"));
}
