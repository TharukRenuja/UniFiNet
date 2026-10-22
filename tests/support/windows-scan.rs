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

fn targetGuid() -> GUID {
    GUID::from_u128(0x0123456789abcdef0123456789abcdef)
}
fn header(code: u32) -> L2_NOTIFICATION_DATA {
    L2_NOTIFICATION_DATA {
        NotificationSource: WLAN_NOTIFICATION_SOURCE_ACM,
        NotificationCode: code,
        InterfaceGuid: targetGuid(),
        dwDataSize: 0,
        pData: std::ptr::null_mut(),
    }
}
fn context(state: &notificationState) -> *mut c_void {
    (state as *const notificationState).cast_mut().cast()
}
#[test]
fn callbackFiltersAndCopiesOnlySelectedScalarNotices() {
    #[cfg(target_pointer_width = "64")]
    {
        assert_eq!(std::mem::size_of::<L2_NOTIFICATION_DATA>(), 40);
        assert_eq!(std::mem::offset_of!(L2_NOTIFICATION_DATA, InterfaceGuid), 8);
        assert_eq!(std::mem::offset_of!(L2_NOTIFICATION_DATA, dwDataSize), 24);
        assert_eq!(std::mem::offset_of!(L2_NOTIFICATION_DATA, pData), 32);
    }

    let (state, receiver) = notificationState::new(targetGuid());
    let mut event = header(wlan_notification_acm_scan_complete as u32);
    event.InterfaceGuid = GUID::default();
    event.pData = std::ptr::NonNull::<u32>::dangling().as_ptr().cast();
    event.dwDataSize = u32::MAX;
    unsafe {
        callback(&mut event, context(&state));
    }
    assert!(receiver.try_recv().is_err());
    event.InterfaceGuid = targetGuid();
    event.NotificationSource = 16;
    unsafe {
        callback(&mut event, context(&state));
    }
    assert!(receiver.try_recv().is_err());
    event.NotificationSource = WLAN_NOTIFICATION_SOURCE_ACM;
    event.NotificationCode = 999;
    unsafe {
        callback(&mut event, context(&state));
    }
    assert!(receiver.try_recv().is_err());
    event.NotificationCode = wlan_notification_acm_scan_complete as u32;
    unsafe {
        callback(&mut event, context(&state));
    }
    assert_eq!(receiver.try_recv().unwrap(), notice::complete);
    event.NotificationCode = wlan_notification_acm_interface_removal as u32;
    unsafe {
        callback(&mut event, context(&state));
    }
    assert_eq!(receiver.try_recv().unwrap(), notice::removed);
    let reason = 0x12345678u32;
    let mut payload = vec![0; 5];
    payload[1..].copy_from_slice(&reason.to_ne_bytes());
    event.NotificationCode = wlan_notification_acm_scan_fail as u32;
    event.dwDataSize = 4;
    event.pData = unsafe { payload.as_mut_ptr().add(1).cast() };
    unsafe {
        callback(&mut event, context(&state));
    }
    assert_eq!(receiver.try_recv().unwrap(), notice::failed(reason));
}
#[test]
fn malformedPayloadsAndQueueLossAreVisibleWithoutNativePointerRetention() {
    let (state, receiver) = notificationState::new(targetGuid());
    unsafe {
        callback(std::ptr::null_mut(), context(&state));
        callback(std::ptr::null_mut(), std::ptr::null_mut());
    }
    assert_eq!(receiver.try_recv().unwrap(), notice::malformed);
    let mut event = header(wlan_notification_acm_scan_fail as u32);
    for size in [0, 1, 3, 4] {
        event.dwDataSize = size;
        event.pData = if size < 4 {
            std::ptr::NonNull::<u32>::dangling().as_ptr().cast()
        } else {
            std::ptr::null_mut()
        };
        unsafe {
            callback(&mut event, context(&state));
        }
        assert_eq!(receiver.try_recv().unwrap(), notice::malformed);
    }
    let mut event = header(wlan_notification_acm_scan_complete as u32);
    for _ in 0..9 {
        unsafe {
            callback(&mut event, context(&state));
        }
    }
    assert!(state.lost());
    let mut reason = None;
    assert_eq!(
        wait(
            &receiver,
            &state,
            Instant::now() + std::time::Duration::from_secs(1),
            &mut reason
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::InvalidData
    );
}
#[test]
fn callbackConcurrencyAndObservationOutcomeAreBounded() {
    let (state, receiver) = notificationState::new(targetGuid());
    std::thread::scope(|scope| {
        for _ in 0..16 {
            let state = &state;
            scope.spawn(move || {
                let mut event = header(wlan_notification_acm_scan_complete as u32);
                unsafe {
                    callback(&mut event, context(state));
                }
            });
        }
    });
    assert!(state.lost());
    assert_eq!(receiver.try_iter().count(), 8);
    for (event, kind) in [
        (notice::failed(123), io::ErrorKind::Other),
        (notice::removed, io::ErrorKind::NotConnected),
        (notice::malformed, io::ErrorKind::InvalidData),
    ] {
        let (state, receiver) = notificationState::new(targetGuid());
        state.send(event);
        let mut reason = None;
        assert_eq!(
            wait(
                &receiver,
                &state,
                Instant::now() + std::time::Duration::from_secs(1),
                &mut reason
            )
            .unwrap_err()
            .kind(),
            kind
        );
        assert_eq!(
            reason,
            if event == notice::failed(123) {
                Some(123)
            } else {
                None
            }
        );
    }
    let (state, receiver) = notificationState::new(targetGuid());
    let mut reason = None;
    assert_eq!(
        wait(&receiver, &state, Instant::now(), &mut reason)
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(
        wait(
            &receiver,
            &state,
            Instant::now() + std::time::Duration::from_millis(2),
            &mut reason
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::TimedOut
    );
    state.send(notice::complete);
    wait(
        &receiver,
        &state,
        Instant::now() + std::time::Duration::from_secs(1),
        &mut reason,
    )
    .unwrap();
    drop(receiver);
    state.send(notice::complete);
    assert!(state.lost());
}
#[test]
fn teardownPolicyAndObservationErrorsNeverClaimUnsafeCleanSuccess() {
    for (unregister, close, expected) in [
        (0, 0, (None, false)),
        (5, 0, (None, false)),
        (0, 6, (Some(6), false)),
        (5, 6, (Some(6), true)),
    ] {
        assert_eq!(teardownPolicy(unregister, close), expected);
    }
    let receipt = windowsScanReceipt {
        nativeInterfaceGuid: "privateGuid".into(),
    };
    for (cleanup, retained, loss) in [(Some(6), true, false), (None, false, true)] {
        let mut detail = emptyWaitError();
        detail.submissionAttempted = true;
        detail.receipt = Some(receipt.clone());
        detail.cleanupNativeError = cleanup;
        detail.callbackStateRetained = retained;
        detail.notificationLoss = loss;
        let error = finishObservation(
            Ok(crate::system::wifi::windowsScanObservation {
                receipt: receipt.clone(),
            }),
            Instant::now() + std::time::Duration::from_secs(1),
            detail,
        )
        .unwrap_err();
        let detail = error
            .get_ref()
            .unwrap()
            .downcast_ref::<crate::system::wifi::windowsScanWaitError>()
            .unwrap();
        assert_eq!(detail.cleanupNativeError, cleanup);
        assert_eq!(detail.callbackStateRetained, retained);
        assert_eq!(detail.notificationLoss, loss);
        assert!(!format!("{error:?}").contains("privateGuid"));
    }
    let mut detail = emptyWaitError();
    detail.submissionAttempted = true;
    detail.receipt = Some(receipt);
    detail.nativeReasonCode = Some(123);
    let error = finishObservation(Err(io::Error::from_raw_os_error(5)), Instant::now(), detail)
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    let detail = error
        .get_ref()
        .unwrap()
        .downcast_ref::<crate::system::wifi::windowsScanWaitError>()
        .unwrap();
    assert_eq!(detail.nativeOsError, Some(5));
    assert_eq!(detail.nativeReasonCode, Some(123));
    assert!(detail.receipt.is_some());
}
