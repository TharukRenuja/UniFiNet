//! Native Wi-Fi inspection; active scan requests require the separate wifiScan feature.
#![allow(non_snake_case, non_camel_case_types)]
use crate::system::wifi::{wifiRadioState, windowsWifiPhy};
use std::io;
#[path = "bss.rs"]
mod bss;
#[path = "links.rs"]
mod links;
#[cfg(feature = "wifiScan")]
#[path = "scan.rs"]
mod scan;

#[cfg(feature = "wifiControl")]
#[path = "connection-events.rs"]
mod connectionEvents;

#[cfg(any(feature = "wifiControl", feature = "wifiScan"))]
#[path = "notifications.rs"]
mod notifications;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn radioState(value: i32) -> wifiRadioState {
    match value {
        1 => wifiRadioState::on,
        2 => wifiRadioState::off,
        other => wifiRadioState::unknown(other),
    }
}
fn interfaceCount(count: u32) -> io::Result<usize> {
    if count > 1024 {
        return Err(invalid("Native Wi-Fi interface count exceeds 1024"));
    }
    Ok(count as usize)
}
// Windows ABI is little-endian: DWORD count followed by up to 64 three-DWORD records.
fn decodePhys(bytes: &[u8]) -> io::Result<Vec<windowsWifiPhy>> {
    if bytes.len() < 4 || bytes.len() > 1024 * 1024 {
        return Err(invalid("Invalid native Wi-Fi radio buffer size"));
    }
    let count = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
    if count > 64 || bytes.len() < 4 + count * 12 {
        return Err(invalid(
            "Invalid native Wi-Fi PHY count or truncated buffer",
        ));
    }
    let mut phys = Vec::with_capacity(count);
    for record in bytes[4..4 + count * 12].as_chunks::<12>().0 {
        let nativeIndex = u32::from_le_bytes(record[..4].try_into().unwrap());
        if phys
            .iter()
            .any(|phy: &windowsWifiPhy| phy.nativeIndex == nativeIndex)
        {
            return Err(invalid("Duplicate native Wi-Fi PHY index"));
        }
        phys.push(windowsWifiPhy {
            nativeIndex,
            software: radioState(i32::from_le_bytes(record[4..8].try_into().unwrap())),
            hardware: radioState(i32::from_le_bytes(record[8..12].try_into().unwrap())),
        });
    }
    Ok(phys)
}

#[cfg(windows)]
mod native {
    use super::*;
    use crate::system::{
        timeout::remaining,
        wifi::{
            wifiRadioSnapshot, windowsBssSnapshot, windowsWifiInterface, windowsWifiLink,
            windowsWifiLinkSnapshot,
        },
    };
    use std::{ffi::c_void, ptr, time::Instant};
    use windows_sys::Win32::{
        Foundation::HANDLE,
        NetworkManagement::WiFi::{
            WLAN_BSS_LIST, WLAN_INTERFACE_INFO, WLAN_INTERFACE_INFO_LIST, WLAN_PHY_RADIO_STATE,
            WLAN_RADIO_STATE, WlanCloseHandle, WlanEnumInterfaces, WlanFreeMemory,
            WlanGetNetworkBssList, WlanOpenHandle, WlanQueryInterface, dot11_BSS_type_any,
            wlan_intf_opcode_current_connection, wlan_intf_opcode_radio_state,
        },
    };
    const _: () = {
        assert!(std::mem::size_of::<WLAN_RADIO_STATE>() == 772);
        assert!(std::mem::offset_of!(WLAN_RADIO_STATE, PhyRadioState) == 4);
        assert!(std::mem::size_of::<WLAN_PHY_RADIO_STATE>() == 12);
        assert!(std::mem::offset_of!(WLAN_PHY_RADIO_STATE, dot11SoftwareRadioState) == 4);
        assert!(std::mem::offset_of!(WLAN_PHY_RADIO_STATE, dot11HardwareRadioState) == 8);
    };
    struct ownedSession(HANDLE);
    impl Drop for ownedSession {
        fn drop(&mut self) {
            unsafe {
                WlanCloseHandle(self.0, ptr::null());
            }
        }
    }
    struct ownedMemory(*mut c_void);
    impl Drop for ownedMemory {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    WlanFreeMemory(self.0);
                }
            }
        }
    }
    fn nativeResult(status: u32) -> io::Result<()> {
        if status == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(status as i32))
        }
    }
    fn openSession(deadline: Instant) -> io::Result<ownedSession> {
        remaining(deadline)?;
        let mut handle = ptr::null_mut();
        let mut version = 0;
        nativeResult(unsafe { WlanOpenHandle(2, ptr::null(), &mut version, &mut handle) })?;
        if handle.is_null() {
            return Err(invalid("Native Wi-Fi returned a null session"));
        }
        let session = ownedSession(handle);
        remaining(deadline)?;
        if version & 0xffff < 2 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Native Wi-Fi API version 2 is required",
            ));
        }
        Ok(session)
    }
    fn listInterfaces(
        session: &ownedSession,
        deadline: Instant,
    ) -> io::Result<Vec<(String, windows_sys::core::GUID, i32)>> {
        remaining(deadline)?;
        let mut pointer: *mut WLAN_INTERFACE_INFO_LIST = ptr::null_mut();
        let status = unsafe { WlanEnumInterfaces(session.0, ptr::null(), &mut pointer) };
        nativeResult(status)?;
        let allocation = ownedMemory(pointer.cast());
        remaining(deadline)?;
        if allocation.0.is_null() {
            return Err(invalid("Native Wi-Fi returned a null interface list"));
        }
        // The OS owns the returned allocation contract; the count cap bounds our copy.
        let count = interfaceCount(unsafe { (*pointer).dwNumberOfItems })?;
        let rows = unsafe { ptr::addr_of!((*pointer).InterfaceInfo).cast::<WLAN_INTERFACE_INFO>() };
        let mut interfaces: Vec<(String, windows_sys::core::GUID, i32)> = Vec::with_capacity(count);
        for index in 0..count {
            remaining(deadline)?;
            let row = unsafe { rows.add(index).read() };
            let guid = row.InterfaceGuid;
            let nativeGuid = format!(
                "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                guid.data1,
                guid.data2,
                guid.data3,
                guid.data4[0],
                guid.data4[1],
                guid.data4[2],
                guid.data4[3],
                guid.data4[4],
                guid.data4[5],
                guid.data4[6],
                guid.data4[7]
            );
            if interfaces.iter().any(|item| item.0 == nativeGuid) {
                return Err(invalid("Duplicate native Wi-Fi interface GUID"));
            }
            interfaces.push((nativeGuid, guid, row.isState));
        }
        Ok(interfaces)
    }
    pub(crate) fn readRadio(deadline: Instant) -> io::Result<wifiRadioSnapshot> {
        let session = openSession(deadline)?;
        let mut interfaces = Vec::new();
        for (nativeGuid, guid, nativeState) in listInterfaces(&session, deadline)? {
            remaining(deadline)?;
            let mut data = ptr::null_mut();
            let mut length = 0;
            let status = unsafe {
                WlanQueryInterface(
                    session.0,
                    &guid,
                    wlan_intf_opcode_radio_state,
                    ptr::null(),
                    &mut length,
                    &mut data,
                    ptr::null_mut(),
                )
            };
            nativeResult(status)?;
            let radioAllocation = ownedMemory(data);
            remaining(deadline)?;
            if data.is_null() || !(4..=1024 * 1024).contains(&length) {
                return Err(invalid("Invalid native Wi-Fi radio allocation"));
            }
            let phys = decodePhys(unsafe {
                std::slice::from_raw_parts(radioAllocation.0.cast::<u8>(), length as usize)
            })?;
            interfaces.push(windowsWifiInterface {
                nativeGuid,
                nativeState,
                phys,
            });
        }
        remaining(deadline)?;
        Ok(wifiRadioSnapshot::windowsInterfaces { interfaces })
    }
    pub(crate) fn listLinks(
        deadline: Instant,
        maxRecords: usize,
    ) -> io::Result<windowsWifiLinkSnapshot> {
        let session = openSession(deadline)?;
        let interfaces = listInterfaces(&session, deadline)?;
        let truncated = interfaces.len() > maxRecords;
        let mut links = Vec::with_capacity(interfaces.len().min(maxRecords));
        let mut receivedBytes = 0usize;
        for (nativeInterfaceGuid, guid, enumeratedState) in interfaces.into_iter().take(maxRecords)
        {
            remaining(deadline)?;
            let mut data = ptr::null_mut();
            let mut length = 0;
            let status = unsafe {
                WlanQueryInterface(
                    session.0,
                    &guid,
                    wlan_intf_opcode_current_connection,
                    ptr::null(),
                    &mut length,
                    &mut data,
                    ptr::null_mut(),
                )
            };
            let connection = if !links::queryHasAttributes(status)? {
                // Failure output pointers have no ownership contract; never free/dereference them.
                remaining(deadline)?;
                None
            } else {
                let allocation = ownedMemory(data);
                remaining(deadline)?;
                if data.is_null() || length as usize > 1024 * 1024 || length == 0 {
                    return Err(invalid("Invalid native Wi-Fi connection allocation"));
                }
                receivedBytes = receivedBytes
                    .checked_add(length as usize)
                    .ok_or_else(|| invalid("Native connection reply budget overflow"))?;
                if receivedBytes > 16 * 1024 * 1024 {
                    return Err(invalid("Native connection replies exceed byte limit"));
                }
                Some(links::decode(unsafe {
                    std::slice::from_raw_parts(allocation.0.cast::<u8>(), length as usize)
                })?)
            };
            links.push(windowsWifiLink {
                nativeInterfaceGuid,
                enumeratedState,
                connection,
            });
        }
        remaining(deadline)?;
        Ok(windowsWifiLinkSnapshot { links, truncated })
    }
    #[cfg(feature = "wifiControl")]
    fn profileParameters(
        profile: &[u16],
    ) -> windows_sys::Win32::NetworkManagement::WiFi::WLAN_CONNECTION_PARAMETERS {
        use windows_sys::Win32::NetworkManagement::WiFi::*;
        let mut value = WLAN_CONNECTION_PARAMETERS::default();
        value.wlanConnectionMode = wlan_connection_mode_profile;
        value.strProfile = profile.as_ptr();
        value.dot11BssType = dot11_BSS_type_infrastructure;
        value
    }
    #[cfg(all(test, feature = "wifiControl"))]
    #[test]
    fn profileRequestFields() {
        let profile = vec![116u16, 0];
        let value = profileParameters(&profile);
        assert_eq!(value.strProfile, profile.as_ptr());
        assert_eq!(value.wlanConnectionMode, 0);
        assert_eq!(value.dot11BssType, 1);
        assert_eq!(value.dwFlags, 0);
        assert!(value.pDot11Ssid.is_null() && value.pDesiredBssidList.is_null());
    }
    #[cfg(feature = "wifiControl")]
    pub(crate) fn connectProfile(
        deadline: Instant,
        request: &crate::control::wifi::windowsProfileRequest,
    ) -> io::Result<crate::control::wifi::windowsProfileReceipt> {
        use windows_sys::Win32::NetworkManagement::WiFi::WlanConnect;
        let mut attempted = false;
        let mut acknowledged = false;
        let result = (|| {
            let session = openSession(deadline)?;
            let operation = (|| {
                let target = request.nativeInterfaceGuid.to_ascii_lowercase();
                let guid = listInterfaces(&session, deadline)?
                    .into_iter()
                    .find(|row| row.0 == target)
                    .map(|row| row.1)
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::NotFound, "Native WLAN interface missing")
                    })?;
                let profile: Vec<u16> = request.profileName.encode_utf16().chain(Some(0)).collect();
                let parameters = profileParameters(&profile);
                remaining(deadline)?;
                attempted = true;
                nativeResult(unsafe { WlanConnect(session.0, &guid, &parameters, ptr::null()) })?;
                acknowledged = true;

                Ok(crate::control::wifi::windowsProfileReceipt {
                    nativeInterfaceGuid: target,
                })
            })();
            let handle = session.0;
            std::mem::forget(session);
            let cleanup = nativeResult(unsafe { WlanCloseHandle(handle, ptr::null()) });
            match operation {
                Ok(receipt) => {
                    cleanup?;
                    Ok(receipt)
                }
                Err(error) => Err(error),
            }
        })();
        match result {
            Ok(receipt) => {
                crate::control::finishChange(deadline, Ok(()), attempted, acknowledged)?;
                Ok(receipt)
            }
            Err(error) => {
                crate::control::finishChange(deadline, Err(error), attempted, acknowledged)?;
                unreachable!()
            }
        }
    }
    #[cfg(feature = "wifiControl")]
    pub(crate) fn disconnect(deadline: Instant, target: &str) -> io::Result<()> {
        let mut attempted = false;
        let mut acknowledged = false;
        let result = (|| {
            let session = openSession(deadline)?;
            let operation = (|| {
                let guid = listInterfaces(&session, deadline)?
                    .into_iter()
                    .find(|row| row.0.eq_ignore_ascii_case(target))
                    .map(|row| row.1)
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::NotFound, "Native WLAN interface missing")
                    })?;
                remaining(deadline)?;
                attempted = true;
                nativeResult(unsafe {
                    windows_sys::Win32::NetworkManagement::WiFi::WlanDisconnect(
                        session.0,
                        &guid,
                        ptr::null(),
                    )
                })?;
                acknowledged = true;
                Ok(())
            })();
            let handle = session.0;
            std::mem::forget(session);
            let cleanup = nativeResult(unsafe { WlanCloseHandle(handle, ptr::null()) });
            operation.and(cleanup)
        })();
        crate::control::finishChange(deadline, result, attempted, acknowledged)
    }
    #[cfg(feature = "wifiScan")]
    pub(crate) fn requestScan(
        deadline: Instant,
        nativeInterfaceGuid: &str,
    ) -> io::Result<crate::system::wifi::windowsScanReceipt> {
        let mut attempted = false;
        let result = (|| {
            let (session, guid, target) = prepareScan(deadline, nativeInterfaceGuid)?;
            remaining(deadline)?;
            attempted = true;
            submitScan(&session, &guid)?;
            Ok(crate::system::wifi::windowsScanReceipt {
                nativeInterfaceGuid: target,
            })
        })();
        // Include session cleanup in the final cooperative deadline check.
        scan::finish(result, deadline, attempted)
    }
    #[cfg(feature = "wifiScan")]
    fn prepareScan(
        deadline: Instant,
        name: &str,
    ) -> io::Result<(ownedSession, windows_sys::core::GUID, String)> {
        let target = scan::normalizeGuid(name)?;
        let session = openSession(deadline)?;
        let guid = findScanGuid(&session, deadline, &target)?;
        Ok((session, guid, target))
    }
    #[cfg(feature = "wifiScan")]
    fn findScanGuid(
        session: &ownedSession,
        deadline: Instant,
        target: &str,
    ) -> io::Result<windows_sys::core::GUID> {
        listInterfaces(session, deadline)?
            .into_iter()
            .find(|item| item.0 == target)
            .map(|item| item.1)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "Wi-Fi scan target is not a current native interface",
                )
            })
    }
    #[cfg(feature = "wifiScan")]
    fn submitScan(session: &ownedSession, guid: &windows_sys::core::GUID) -> io::Result<()> {
        nativeResult(unsafe {
            windows_sys::Win32::NetworkManagement::WiFi::WlanScan(
                session.0,
                guid,
                ptr::null(),
                ptr::null(),
                ptr::null(),
            )
        })
    }
    #[cfg(any(feature = "wifiScan", feature = "wifiControl"))]
    struct notificationRegistration<event> {
        session: std::mem::ManuallyDrop<ownedSession>,
        state: Option<std::ptr::NonNull<notifications::notificationState<event>>>,
        cleaned: bool,
        registrationAttempted: bool,
    }
    #[cfg(any(feature = "wifiScan", feature = "wifiControl"))]
    impl<event> notificationRegistration<event> {
        fn state(&self) -> io::Result<&notifications::notificationState<event>> {
            self.state
                .map(|pointer| unsafe { pointer.as_ref() })
                .ok_or_else(|| invalid("Missing native WLAN callback state"))
        }
        fn register(
            &mut self,
            callback: windows_sys::Win32::NetworkManagement::WiFi::WLAN_NOTIFICATION_CALLBACK,
        ) -> io::Result<()> {
            let context = (self.state()? as *const notifications::notificationState<event>).cast();
            self.registrationAttempted = true;
            nativeResult(unsafe {
                windows_sys::Win32::NetworkManagement::WiFi::WlanRegisterNotification(
                    self.session.0,
                    windows_sys::Win32::NetworkManagement::WiFi::WLAN_NOTIFICATION_SOURCE_ACM,
                    0,
                    callback,
                    context,
                    ptr::null(),
                    ptr::null_mut(),
                )
            })
        }
        fn cleanup(&mut self) -> (Option<i32>, bool, bool) {
            if self.cleaned {
                return (None, false, false);
            }
            self.cleaned = true;
            let unregister = if self.registrationAttempted {
                unsafe {
                    windows_sys::Win32::NetworkManagement::WiFi::WlanRegisterNotification(
                        self.session.0,
                        0,
                        0,
                        None,
                        ptr::null(),
                        ptr::null(),
                        ptr::null_mut(),
                    )
                }
            } else {
                0
            };
            let close = unsafe { WlanCloseHandle(self.session.0, ptr::null()) };
            let (error, retain) = notifications::teardownPolicy(unregister, close);
            let lost = self
                .state
                .is_some_and(|pointer| unsafe { pointer.as_ref() }.lost());
            if let Some(state) = self.state.take() {
                // Failed teardown retains allocation; otherwise callback quiescence permits reclaim.
                if !retain {
                    unsafe {
                        drop(Box::from_raw(state.as_ptr()));
                    }
                }
            }
            (error, retain, lost)
        }
    }
    #[cfg(any(feature = "wifiScan", feature = "wifiControl"))]
    impl<event> Drop for notificationRegistration<event> {
        fn drop(&mut self) {
            let _ = self.cleanup();
        }
    }
    #[cfg(feature = "wifiScan")]
    pub(crate) fn requestScanAndWait(
        deadline: Instant,
        name: &str,
    ) -> io::Result<crate::system::wifi::windowsScanObservation> {
        let mut detail = scan::emptyWaitError();
        let result = (|| {
            let target = scan::normalizeGuid(name)?;
            let session = openSession(deadline)?;
            let mut registration = notificationRegistration {
                session: std::mem::ManuallyDrop::new(session),
                state: None,
                cleaned: false,
                registrationAttempted: false,
            };
            let operation = (|| {
                let guid = findScanGuid(&registration.session, deadline, &target)?;
                let (state, receiver) = scan::notificationState::new(guid);
                registration.state = std::ptr::NonNull::new(Box::into_raw(state));
                remaining(deadline)?;
                registration.register(Some(scan::callback))?;
                let state = registration.state()?;
                remaining(deadline)?;
                detail.submissionAttempted = true;
                submitScan(&registration.session, &guid)?;
                let receipt = crate::system::wifi::windowsScanReceipt {
                    nativeInterfaceGuid: target,
                };
                detail.receipt = Some(receipt.clone());
                scan::wait(&receiver, state, deadline, &mut detail.nativeReasonCode)?;
                Ok(crate::system::wifi::windowsScanObservation { receipt })
            })();
            let (error, retained, lost) = registration.cleanup();
            detail.cleanupNativeError = error;
            detail.callbackStateRetained = retained;
            detail.notificationLoss = lost;
            operation
        })();
        scan::finishObservation(result, deadline, detail)
    }

    #[cfg(feature = "wifiControl")]
    pub(crate) fn observeConnection(
        deadline: Instant,
        name: &str,
    ) -> io::Result<crate::control::wifi::windowsConnectionObservation> {
        use crate::control::wifi::{
            windowsConnectionObservation, windowsConnectionObservationError,
        };
        let mut detail = windowsConnectionObservationError {
            partial: windowsConnectionObservation::default(),
            nativeOsError: None,
            notificationLoss: false,
            cleanupNativeError: None,
            callbackStateRetained: false,
        };
        let result = (|| {
            let target = name.to_ascii_lowercase();
            let session = openSession(deadline)?;
            let mut registration = notificationRegistration {
                session: std::mem::ManuallyDrop::new(session),
                state: None,
                cleaned: false,
                registrationAttempted: false,
            };
            let operation = (|| {
                let guid = listInterfaces(&registration.session, deadline)?
                    .into_iter()
                    .find(|item| item.0 == target)
                    .map(|item| item.1)
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::NotFound, "WLAN interface unavailable")
                    })?;
                let (state, receiver) = connectionEvents::notificationState::new(guid);
                registration.state = std::ptr::NonNull::new(Box::into_raw(state));
                remaining(deadline)?;
                registration.register(Some(connectionEvents::callback))?;
                detail.partial.baselineOrderingUncertain = true;
                detail.partial.baselineNativeState = Some(
                    listInterfaces(&registration.session, deadline)?
                        .into_iter()
                        .find(|item| item.0 == target)
                        .map(|item| item.2)
                        .ok_or_else(|| {
                            io::Error::new(io::ErrorKind::NotFound, "WLAN interface unavailable")
                        })?,
                );
                connectionEvents::wait(
                    &receiver,
                    registration.state()?,
                    deadline,
                    &mut detail.partial.events,
                )
            })();
            let (error, retained, lost) = registration.cleanup();
            detail.cleanupNativeError = error;
            detail.callbackStateRetained = retained;
            detail.notificationLoss = lost;
            operation
        })();
        connectionEvents::finish(result, detail)
    }

    #[cfg(all(test, feature = "wifiControl"))]
    #[test]
    #[ignore = "explicit Windows ACM read-only connection observation; requires unifinetWifiInterface"]
    fn nativeWindowsConnectionObservation() {
        let name =
            std::env::var("unifinetWifiInterface").expect("Set an explicit WLAN interface GUID");
        for _ in 0..3 {
            let observation = crate::control::wifi::observeWindowsConnection(
                std::time::Duration::from_millis(500),
                &name,
            )
            .unwrap();
            assert!(observation.baselineNativeState.is_some());
            assert!(observation.baselineOrderingUncertain);
            assert!(observation.events.len() <= 128);
            println!(
                "native connection window completed; events={}",
                observation.events.len()
            );
        }
    }
    #[cfg(all(test, feature = "wifiControl"))]
    #[test]
    #[ignore = "explicit Windows ACM connection callback registration/teardown; no RF or connection requests"]
    fn nativeWindowsConnectionCallbackTeardown() {
        for _ in 0..16 {
            let session = openSession(Instant::now() + std::time::Duration::from_secs(5)).unwrap();
            let (state, receiver) =
                connectionEvents::notificationState::new(windows_sys::core::GUID::default());
            let mut registration = notificationRegistration {
                session: std::mem::ManuallyDrop::new(session),
                state: std::ptr::NonNull::new(Box::into_raw(state)),
                cleaned: false,
                registrationAttempted: false,
            };
            registration
                .register(Some(connectionEvents::callback))
                .unwrap();
            let (error, retained, lost) = registration.cleanup();
            assert_eq!(error, None);
            assert!(!retained);
            assert!(!lost);
            assert!(registration.state.is_none());
            assert!(receiver.try_recv().is_err());
        }
    }
    #[cfg(all(test, feature = "wifiScan"))]
    #[test]
    #[ignore = "explicit Windows ACM registration/teardown only; no RF scan request"]
    fn nativeWindowsScanCallbackTeardown() {
        for _ in 0..16 {
            let session = openSession(Instant::now() + std::time::Duration::from_secs(5)).unwrap();
            let (state, receiver) =
                scan::notificationState::new(windows_sys::core::GUID::default());
            let mut registration = notificationRegistration {
                session: std::mem::ManuallyDrop::new(session),
                state: std::ptr::NonNull::new(Box::into_raw(state)),
                cleaned: false,
                registrationAttempted: false,
            };
            registration.register(Some(scan::callback)).unwrap();
            let (error, retained, lost) = registration.cleanup();
            assert_eq!(error, None);
            assert!(!retained);
            assert!(!lost);
            assert!(registration.state.is_none());
            assert!(receiver.try_recv().is_err());
        }
        println!("native notification sessions closed=16; no RF requests");
    }
    pub(crate) fn listBss(deadline: Instant, maxRecords: usize) -> io::Result<windowsBssSnapshot> {
        let session = openSession(deadline)?;
        let mut records = Vec::new();
        let mut truncated = false;
        let mut receivedBytes = 0usize;
        for (nativeGuid, guid, _) in listInterfaces(&session, deadline)? {
            remaining(deadline)?;
            let mut pointer: *mut WLAN_BSS_LIST = ptr::null_mut();
            let status = unsafe {
                WlanGetNetworkBssList(
                    session.0,
                    &guid,
                    ptr::null(),
                    dot11_BSS_type_any,
                    0,
                    ptr::null(),
                    &mut pointer,
                )
            };
            nativeResult(status)?;
            let allocation = ownedMemory(pointer.cast());
            remaining(deadline)?;
            if allocation.0.is_null() {
                return Err(invalid("Native Wi-Fi returned a null BSS list"));
            }
            let total = unsafe { ptr::addr_of!((*pointer).dwTotalSize).read_unaligned() } as usize;
            if !(8..=16 * 1024 * 1024).contains(&total) {
                return Err(invalid("Native BSS allocation exceeds byte limit"));
            }
            receivedBytes = receivedBytes
                .checked_add(total)
                .ok_or_else(|| invalid("Native BSS reply size overflow"))?;
            if receivedBytes > 16 * 1024 * 1024 {
                return Err(invalid("Native BSS replies exceed aggregate byte limit"));
            }
            let bytes = unsafe { std::slice::from_raw_parts(allocation.0.cast::<u8>(), total) };
            let (mut batch, more) = bss::decode(bytes, &nativeGuid, maxRecords - records.len())?;
            records.append(&mut batch);
            if more {
                truncated = true;
                break;
            }
        }
        remaining(deadline)?;
        Ok(windowsBssSnapshot { records, truncated })
    }
}
#[cfg(windows)]
pub(crate) use native::{listBss, listLinks, readRadio};
#[cfg(all(windows, feature = "wifiScan"))]
pub(crate) use native::{requestScan, requestScanAndWait};

#[cfg(test)]
mod checks {
    use super::*;
    fn buffer(records: &[(u32, i32, i32)]) -> Vec<u8> {
        let mut bytes = (records.len() as u32).to_le_bytes().to_vec();
        for (index, software, hardware) in records {
            bytes.extend(index.to_le_bytes());
            bytes.extend(software.to_le_bytes());
            bytes.extend(hardware.to_le_bytes());
        }
        bytes
    }
    #[test]
    fn nativeRadioStatesAndUnknowns() {
        let phys = decodePhys(&buffer(&[(7, 1, 2), (3, 0, 123), (0, -1, 1)])).unwrap();
        assert_eq!(
            phys[0],
            windowsWifiPhy {
                nativeIndex: 7,
                software: wifiRadioState::on,
                hardware: wifiRadioState::off
            }
        );
        assert_eq!(phys[1].software, wifiRadioState::unknown(0));
        assert_eq!(phys[1].hardware, wifiRadioState::unknown(123));
        assert_eq!(phys[2].software, wifiRadioState::unknown(-1));
        assert!(decodePhys(&buffer(&[])).unwrap().is_empty());
        let mut padded = buffer(&[(0, 1, 1)]);
        padded.resize(772, 0);
        assert_eq!(decodePhys(&padded).unwrap().len(), 1);
    }
    #[test]
    fn malformedAndBoundedNativeRadioData() {
        let valid = buffer(&[(0, 1, 2)]);
        for length in 0..valid.len() {
            assert_eq!(
                decodePhys(&valid[..length]).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        assert!(decodePhys(&65u32.to_le_bytes()).is_err());
        assert!(decodePhys(&vec![0; 1024 * 1024 + 1]).is_err());
        assert!(decodePhys(&buffer(&[(1, 1, 1), (1, 2, 2)])).is_err());
        assert!(
            decodePhys(&buffer(
                &(0..64).map(|index| (index, 1, 2)).collect::<Vec<_>>()
            ))
            .is_ok()
        );
        assert_eq!(interfaceCount(0).unwrap(), 0);
        assert_eq!(interfaceCount(1024).unwrap(), 1024);
        assert!(interfaceCount(1025).is_err());
    }
}

#[cfg(all(windows, feature = "wifiControl"))]
pub(crate) use native::connectProfile;

#[cfg(all(windows, feature = "wifiControl"))]
pub(crate) use native::disconnect;

#[cfg(all(windows, feature = "wifiControl"))]
pub(crate) use native::observeConnection;
