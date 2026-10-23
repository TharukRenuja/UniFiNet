//! Copy selected scalar ACM evidence without copying private profile/SSID/XML fields.
#![allow(non_snake_case)]
use crate::control::wifi::windowsConnectionEvent;
use std::{io, mem::offset_of};
use windows_sys::{
    core::GUID,
    Win32::NetworkManagement::WiFi::{
        wlan_notification_acm_connection_attempt_fail, wlan_notification_acm_connection_complete,
        wlan_notification_acm_connection_start, wlan_notification_acm_disconnected,
        wlan_notification_acm_disconnecting, wlan_notification_acm_interface_removal,
        L2_NOTIFICATION_DATA, WLAN_CONNECTION_NOTIFICATION_DATA as nativeData,
        WLAN_NOTIFICATION_SOURCE_ACM,
    },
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
        let mut payload = nativeData::default();
        payload.wlanConnectionMode = 123;
        payload.dot11BssType = 456;
        payload.bSecurityEnabled = -1;
        payload.wlanReasonCode = u32::MAX;
        payload.dwFlags = 0xdeadbeef;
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
