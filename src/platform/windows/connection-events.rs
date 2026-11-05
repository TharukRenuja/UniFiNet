//! Copy selected scalar ACM evidence without copying private profile/SSID/XML fields.
#![allow(non_snake_case)]
use crate::control::wifi::windowsConnectionEvent;
use std::{io, mem::offset_of};
use windows_sys::{
    Win32::NetworkManagement::WiFi::{
        L2_NOTIFICATION_DATA, WLAN_CONNECTION_NOTIFICATION_DATA as nativeData,
        WLAN_NOTIFICATION_SOURCE_ACM, wlan_notification_acm_connection_attempt_fail,
        wlan_notification_acm_connection_complete, wlan_notification_acm_connection_start,
        wlan_notification_acm_disconnected, wlan_notification_acm_disconnecting,
        wlan_notification_acm_interface_removal,
    },
    core::GUID,
};
const _: () = {
    assert!(offset_of!(nativeData, wlanConnectionMode) == 0);
    assert!(offset_of!(nativeData, dot11BssType) == 552);
    assert!(offset_of!(nativeData, bSecurityEnabled) == 556);
    assert!(offset_of!(nativeData, wlanReasonCode) == 560);
    assert!(offset_of!(nativeData, dwFlags) == 564);
};
fn sameGuid(left: &GUID, right: &GUID) -> bool {
    left.data1 == right.data1
        && left.data2 == right.data2
        && left.data3 == right.data3
        && left.data4 == right.data4
}
/// Caller supplies a readable OS-owned notification header and payload of dwDataSize bytes.
/// No reference or pointer into native memory escapes this call.
pub(super) unsafe fn decode(
    data: *const L2_NOTIFICATION_DATA,
    target: &GUID,
) -> io::Result<Option<windowsConnectionEvent>> {
    if data.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Missing WLAN notification",
        ));
    }
    let header = unsafe { data.read_unaligned() };
    if header.NotificationSource != WLAN_NOTIFICATION_SOURCE_ACM
        || !sameGuid(&header.InterfaceGuid, target)
    {
        return Ok(None);
    }
    let code = header.NotificationCode;
    let mut event = windowsConnectionEvent {
        nativeCode: code,
        nativeReason: None,
        nativeConnectionMode: None,
        nativeBssType: None,
        nativeSecurityEnabled: None,
        nativeFlags: None,
    };
    if code == wlan_notification_acm_interface_removal as u32 {
        return Ok(Some(event));
    }
    if ![
        wlan_notification_acm_connection_start,
        wlan_notification_acm_connection_complete,
        wlan_notification_acm_connection_attempt_fail,
        wlan_notification_acm_disconnecting,
        wlan_notification_acm_disconnected,
    ]
    .iter()
    .any(|value| *value as u32 == code)
    {
        return Ok(None);
    }
    // Variable XML tail is deliberately untouched, including its terminator.
    let prefix = offset_of!(nativeData, dwFlags) + size_of::<u32>();
    if header.pData.is_null() || (header.dwDataSize as usize) < prefix {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Short WLAN connection notification",
        ));
    }
    let bytes = header.pData.cast::<u8>();
    let scalar = |offset| unsafe { bytes.add(offset).cast::<u32>().read_unaligned() };
    event.nativeConnectionMode = Some(scalar(offset_of!(nativeData, wlanConnectionMode)) as i32);
    event.nativeBssType = Some(scalar(offset_of!(nativeData, dot11BssType)) as i32);
    event.nativeSecurityEnabled = Some(scalar(offset_of!(nativeData, bSecurityEnabled)) != 0);
    event.nativeReason = Some(scalar(offset_of!(nativeData, wlanReasonCode)));
    event.nativeFlags = Some(scalar(offset_of!(nativeData, dwFlags)));
    Ok(Some(event))
}
#[cfg(test)]
mod checks {
    use super::*;
    fn target() -> GUID {
        GUID {
            data1: 7,
            data2: 8,
            data3: 9,
            data4: [10; 8],
        }
    }
    #[test]
    fn selectedScalarsNeverCopyPrivateNativeFields() {
        let mut payload = nativeData {
            wlanConnectionMode: 123,
            dot11BssType: 456,
            bSecurityEnabled: -1,
            wlanReasonCode: u32::MAX,
            dwFlags: 0xdeadbeef,
            ..Default::default()
        };
        payload.strProfileName[..7].copy_from_slice(&[112, 114, 105, 118, 97, 116, 101]);
        payload.dot11Ssid.uSSIDLength = 32;
        payload.dot11Ssid.ucSSID = [255; 32];
        payload.strProfileXml = [0xffff];
        let mut header = L2_NOTIFICATION_DATA {
            NotificationSource: WLAN_NOTIFICATION_SOURCE_ACM,
            NotificationCode: wlan_notification_acm_connection_complete as u32,
            InterfaceGuid: target(),
            dwDataSize: (offset_of!(nativeData, dwFlags) + 4) as u32,
            pData: (&mut payload as *mut nativeData).cast(),
        };
        let event = unsafe { decode(&header, &target()) }.unwrap().unwrap();
        assert_eq!(event.nativeReason, Some(u32::MAX));
        assert_eq!(event.nativeConnectionMode, Some(123));
        assert_eq!(event.nativeBssType, Some(456));
        assert_eq!(event.nativeSecurityEnabled, Some(true));
        assert_eq!(event.nativeFlags, Some(0xdeadbeef));
        assert!(!format!("{event:?}").contains("private"));
        for code in [
            wlan_notification_acm_connection_start,
            wlan_notification_acm_connection_complete,
            wlan_notification_acm_connection_attempt_fail,
            wlan_notification_acm_disconnecting,
            wlan_notification_acm_disconnected,
        ] {
            header.NotificationCode = code as u32;
            assert_eq!(
                unsafe { decode(&header, &target()) }
                    .unwrap()
                    .unwrap()
                    .nativeReason,
                Some(u32::MAX)
            );
        }
        header.dwDataSize -= 1;
        assert!(unsafe { decode(&header, &target()) }.is_err());
        header.pData = std::ptr::null_mut();
        assert!(unsafe { decode(&header, &target()) }.is_err());
        header.NotificationCode = wlan_notification_acm_interface_removal as u32;
        assert_eq!(
            unsafe { decode(&header, &target()) }
                .unwrap()
                .unwrap()
                .nativeReason,
            None
        );
        header.NotificationCode = u32::MAX;
        assert!(unsafe { decode(&header, &target()) }.unwrap().is_none());
        header.NotificationCode = wlan_notification_acm_connection_complete as u32;
        header.NotificationSource = 0;
        assert!(unsafe { decode(&header, &target()) }.unwrap().is_none());
        header.NotificationSource = WLAN_NOTIFICATION_SOURCE_ACM;
        header.InterfaceGuid.data1 = 8;
        assert!(unsafe { decode(&header, &target()) }.unwrap().is_none());
        assert!(unsafe { decode(std::ptr::null(), &target()) }.is_err());
    }
}

#[cfg(test)]
mod alignmentChecks {
    use super::*;
    #[test]
    fn nativePrefixMayBeUnalignedAndNeedsNoXmlTail() {
        let target = GUID {
            data1: 1,
            data2: 0,
            data3: 0,
            data4: [0; 8],
        };
        let prefix = offset_of!(nativeData, dwFlags) + 4;
        let mut bytes = vec![0u8; prefix + 1];
        bytes[1 + offset_of!(nativeData, wlanReasonCode)
            ..1 + offset_of!(nativeData, wlanReasonCode) + 4]
            .copy_from_slice(&987u32.to_le_bytes());
        let header = L2_NOTIFICATION_DATA {
            NotificationSource: WLAN_NOTIFICATION_SOURCE_ACM,
            NotificationCode: wlan_notification_acm_disconnected as u32,
            InterfaceGuid: target,
            dwDataSize: prefix as u32,
            pData: unsafe { bytes.as_mut_ptr().add(1).cast() },
        };
        assert_eq!(
            unsafe { decode(&header, &target) }
                .unwrap()
                .unwrap()
                .nativeReason,
            Some(987)
        );
    }
}

pub(super) type connectionNotice = Result<windowsConnectionEvent, ()>;
pub(super) type notificationState = super::notifications::notificationState<connectionNotice>;
/// Registration must keep context alive until native callback quiescence.
pub(super) unsafe extern "system" fn callback(
    data: *mut L2_NOTIFICATION_DATA,
    context: *mut std::ffi::c_void,
) {
    if context.is_null() {
        return;
    }
    let state = unsafe { &*context.cast::<notificationState>() };
    match unsafe { decode(data, &state.target) } {
        Ok(Some(event)) => state.send(Ok(event)),
        Ok(None) => (),
        Err(_) => state.send(Err(())),
    }
}
pub(super) fn wait(
    receiver: &std::sync::mpsc::Receiver<connectionNotice>,
    state: &notificationState,
    deadline: std::time::Instant,
    events: &mut Vec<windowsConnectionEvent>,
) -> io::Result<()> {
    loop {
        if state.lost() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WLAN connection notifications lost",
            ));
        }
        let Some(remaining) = deadline
            .checked_duration_since(std::time::Instant::now())
            .filter(|value| !value.is_zero())
        else {
            return Ok(());
        };
        let message = match receiver.recv_timeout(remaining) {
            Ok(value) => value,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if state.lost() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "WLAN connection notifications lost",
                    ));
                }
                return Ok(());
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "WLAN connection channel closed",
                ));
            }
        };
        if state.lost() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WLAN connection notifications lost",
            ));
        }
        let event = message.map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Malformed WLAN connection notification",
            )
        })?;
        if events.len() >= 128 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WLAN connection event limit reached",
            ));
        }
        let removed = event.nativeCode == wlan_notification_acm_interface_removal as u32;
        events.push(event);
        if removed {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "WLAN interface removed",
            ));
        }
    }
}

#[cfg(test)]
mod deliveryChecks {
    use super::*;
    fn context(state: &notificationState) -> *mut std::ffi::c_void {
        (state as *const notificationState).cast_mut().cast()
    }
    fn removal() -> L2_NOTIFICATION_DATA {
        L2_NOTIFICATION_DATA {
            NotificationSource: WLAN_NOTIFICATION_SOURCE_ACM,
            NotificationCode: wlan_notification_acm_interface_removal as u32,
            InterfaceGuid: GUID::default(),
            dwDataSize: 0,
            pData: std::ptr::null_mut(),
        }
    }
    #[test]
    fn callbackSeparatesScanAndPreservesRemovalEvidence() {
        let (state, receiver) = notificationState::new(GUID::default());
        let mut message = removal();
        message.NotificationCode =
            windows_sys::Win32::NetworkManagement::WiFi::wlan_notification_acm_scan_complete as u32;
        unsafe {
            callback(&mut message, context(&state));
        }
        assert!(receiver.try_recv().is_err());
        message.NotificationCode = wlan_notification_acm_interface_removal as u32;
        unsafe {
            callback(&mut message, context(&state));
        }
        let mut events = Vec::new();
        let error = wait(
            &receiver,
            &state,
            std::time::Instant::now() + std::time::Duration::from_secs(1),
            &mut events,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotConnected);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].nativeReason, None);
        assert!(!state.lost());
    }
    #[test]
    fn malformedQueueLossAndRetentionAreExplicit() {
        let (state, receiver) = notificationState::new(GUID::default());
        unsafe {
            callback(std::ptr::null_mut(), context(&state));
        }
        let mut events = Vec::new();
        assert_eq!(
            wait(
                &receiver,
                &state,
                std::time::Instant::now() + std::time::Duration::from_secs(1),
                &mut events
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidData
        );
        assert!(events.is_empty());
        let mut message = removal();
        for _ in 0..9 {
            unsafe {
                callback(&mut message, context(&state));
            }
        }
        assert!(state.lost());
        assert!(wait(&receiver, &state, std::time::Instant::now(), &mut events).is_err());
        let (state, receiver) = notificationState::new(GUID::default());
        unsafe {
            callback(&mut message, context(&state));
        }
        let event = unsafe { decode(&message, &GUID::default()) }
            .unwrap()
            .unwrap();
        let mut full = vec![event; 128];
        assert_eq!(
            wait(
                &receiver,
                &state,
                std::time::Instant::now() + std::time::Duration::from_secs(1),
                &mut full
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(full.len(), 128);
        drop(receiver);
        unsafe {
            callback(&mut message, context(&state));
        }
        assert!(state.lost());
        unsafe {
            callback(std::ptr::null_mut(), std::ptr::null_mut());
        }
    }
    #[test]
    fn emptyWindowEndsWithoutInventingAnEvent() {
        let (state, receiver) = notificationState::new(GUID::default());
        let mut events = Vec::new();
        wait(
            &receiver,
            &state,
            std::time::Instant::now() + std::time::Duration::from_millis(1),
            &mut events,
        )
        .unwrap();
        assert!(events.is_empty());
        assert!(!state.lost());
    }
}

pub(super) fn finish(
    result: io::Result<()>,
    mut detail: crate::control::wifi::windowsConnectionObservationError,
) -> io::Result<crate::control::wifi::windowsConnectionObservation> {
    detail.nativeOsError = result.as_ref().err().and_then(io::Error::raw_os_error);
    let result = result.and_then(|()| {
        if detail.notificationLoss {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WLAN connection notifications lost",
            ))
        } else if detail.cleanupNativeError.is_some() {
            Err(io::Error::other("WLAN connection teardown failed"))
        } else {
            Ok(())
        }
    });
    match result {
        Ok(()) => Ok(detail.partial),
        Err(error) => Err(io::Error::new(error.kind(), detail)),
    }
}
#[cfg(test)]
mod outcomeChecks {
    use super::*;
    #[test]
    fn cleanupAndNativeErrorsRetainPartialEvidence() {
        use crate::control::wifi::{
            windowsConnectionObservation, windowsConnectionObservationError,
        };
        let partial = windowsConnectionObservation {
            baselineNativeState: Some(123),
            events: Vec::new(),
            baselineOrderingUncertain: true,
        };
        for (lost, cleanup, retained) in [
            (true, None, false),
            (false, Some(6), true),
            (true, Some(87), true),
        ] {
            for native in [None, Some(5)] {
                let detail = windowsConnectionObservationError {
                    partial: partial.clone(),
                    nativeOsError: None,
                    notificationLoss: lost,
                    cleanupNativeError: cleanup,
                    callbackStateRetained: retained,
                };
                let result = native.map_or(Ok(()), |code| Err(io::Error::from_raw_os_error(code)));
                let error = finish(result, detail).unwrap_err();
                let detail = error
                    .get_ref()
                    .unwrap()
                    .downcast_ref::<windowsConnectionObservationError>()
                    .unwrap();
                assert_eq!(detail.partial, partial);
                assert_eq!(detail.nativeOsError, native);
                assert_eq!(detail.notificationLoss, lost);
                assert_eq!(detail.cleanupNativeError, cleanup);
                assert_eq!(detail.callbackStateRetained, retained);
            }
        }
    }
}
