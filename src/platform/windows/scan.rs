//! Scan target validation and uncertainty-preserving completion; no native calls.
#![allow(non_snake_case, non_camel_case_types)]
use crate::system::{
    timeout::remaining,
    wifi::{windowsScanError, windowsScanReceipt},
};
use std::{io, time::Instant};
pub(super) fn normalizeGuid(value: &str) -> io::Result<String> {
    if value.len() != 36
        || value.bytes().enumerate().any(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte != b'-'
            } else {
                !byte.is_ascii_hexdigit()
            }
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Wi-Fi scan target needs a canonical interface GUID",
        ));
    }
    Ok(value.to_ascii_lowercase())
}
pub(super) fn finish(
    result: io::Result<windowsScanReceipt>,
    deadline: Instant,
    submissionAttempted: bool,
) -> io::Result<windowsScanReceipt> {
    let nativeOsError = result.as_ref().err().and_then(io::Error::raw_os_error);
    remaining(deadline).and(result).map_err(|error| {
        io::Error::new(
            error.kind(),
            windowsScanError {
                submissionAttempted,
                nativeOsError: nativeOsError.or(error.raw_os_error()),
            },
        )
    })
}
#[cfg(test)]
#[path = "../../../tests/support/windows-scan.rs"]
mod checks;

use std::{
    ffi::c_void,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, SyncSender, sync_channel},
    },
};
use windows_sys::{
    Win32::NetworkManagement::WiFi::{
        L2_NOTIFICATION_DATA, WLAN_NOTIFICATION_SOURCE_ACM,
        wlan_notification_acm_interface_removal, wlan_notification_acm_scan_complete,
        wlan_notification_acm_scan_fail,
    },
    core::GUID,
};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum notice {
    complete,
    failed(u32),
    removed,
    malformed,
}
pub(super) struct notificationState {
    target: GUID,
    sender: SyncSender<notice>,
    lost: AtomicBool,
}
impl notificationState {
    pub(super) fn new(target: GUID) -> (Box<Self>, Receiver<notice>) {
        let (sender, receiver) = sync_channel(8);
        (
            Box::new(Self {
                target,
                sender,
                lost: AtomicBool::new(false),
            }),
            receiver,
        )
    }
    pub(super) fn lost(&self) -> bool {
        self.lost.load(Ordering::Acquire)
    }
    fn send(&self, value: notice) {
        if self.sender.try_send(value).is_err() {
            self.lost.store(true, Ordering::Release);
        }
    }
}
fn sameGuid(left: &GUID, right: &GUID) -> bool {
    left.data1 == right.data1
        && left.data2 == right.data2
        && left.data3 == right.data3
        && left.data4 == right.data4
}
/// Native registration owns valid callback memory until successful unregister/close.
/// OS provides a readable header and readable reason DWORD when its payload size permits.
pub(super) unsafe extern "system" fn callback(
    data: *mut L2_NOTIFICATION_DATA,
    context: *mut c_void,
) {
    if context.is_null() {
        return;
    }
    let state = unsafe { &*context.cast::<notificationState>() };
    if data.is_null() {
        state.send(notice::malformed);
        return;
    }
    let data = unsafe { data.read_unaligned() };
    if data.NotificationSource != WLAN_NOTIFICATION_SOURCE_ACM
        || !sameGuid(&data.InterfaceGuid, &state.target)
    {
        return;
    }
    let value = match data.NotificationCode {
        code if code == wlan_notification_acm_scan_complete as u32 => notice::complete,
        code if code == wlan_notification_acm_interface_removal as u32 => notice::removed,
        code if code == wlan_notification_acm_scan_fail as u32 => {
            if data.pData.is_null() || data.dwDataSize < 4 {
                notice::malformed
            } else {
                notice::failed(unsafe { data.pData.cast::<u32>().read_unaligned() })
            }
        }
        _ => return,
    };
    state.send(value);
}
pub(super) fn wait(
    receiver: &Receiver<notice>,
    state: &notificationState,
    deadline: Instant,
    reason: &mut Option<u32>,
) -> io::Result<()> {
    if state.lost() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Native scan notifications lost",
        ));
    }
    let value = receiver
        .recv_timeout(remaining(deadline)?)
        .map_err(|error| match error {
            std::sync::mpsc::RecvTimeoutError::Timeout => io::Error::new(
                io::ErrorKind::TimedOut,
                "Native scan observation deadline expired",
            ),
            std::sync::mpsc::RecvTimeoutError::Disconnected => io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Native scan notification channel closed",
            ),
        })?;
    if state.lost() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Native scan notifications lost",
        ));
    }
    match value {
        notice::complete => Ok(()),
        notice::failed(code) => {
            *reason = Some(code);
            Err(io::Error::other("Native scan-fail notification"))
        }
        notice::removed => Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "Native scan interface removed",
        )),
        notice::malformed => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Malformed native scan notification",
        )),
    }
}
/// Successful close also unregisters; only a failed close needs a cleanup error.
pub(super) fn teardownPolicy(unregister: u32, close: u32) -> (Option<i32>, bool) {
    (
        (close != 0).then_some(close as i32),
        unregister != 0 && close != 0,
    )
}
pub(super) fn emptyWaitError() -> crate::system::wifi::windowsScanWaitError {
    crate::system::wifi::windowsScanWaitError {
        submissionAttempted: false,
        receipt: None,
        nativeOsError: None,
        nativeReasonCode: None,
        notificationLoss: false,
        cleanupNativeError: None,
        callbackStateRetained: false,
    }
}
pub(super) fn finishObservation(
    result: io::Result<crate::system::wifi::windowsScanObservation>,
    deadline: Instant,
    mut detail: crate::system::wifi::windowsScanWaitError,
) -> io::Result<crate::system::wifi::windowsScanObservation> {
    detail.nativeOsError = result.as_ref().err().and_then(io::Error::raw_os_error);
    let result = if result.is_ok() && detail.notificationLoss {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Native scan notifications lost",
        ))
    } else if result.is_ok() && detail.cleanupNativeError.is_some() {
        Err(io::Error::other("Native scan teardown failed"))
    } else {
        result
    };
    remaining(deadline)
        .and(result)
        .map_err(|error| io::Error::new(error.kind(), detail))
}
