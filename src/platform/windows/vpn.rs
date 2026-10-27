//! Bounded RAS inventory and explicit pending VPN teardown; no dial or CloseHandle.
#![allow(non_snake_case)]
use crate::system::{
    timeout::remaining,
    vpn::{windowsRasConnection, windowsRasSnapshot},
};
use std::{collections::HashSet, io, time::Instant};
use windows_sys::{
    Win32::NetworkManagement::Rras::{ERROR_BUFFER_TOO_SMALL, HRASCONN, RASCONNSTATUSW, RASCONNW},
    core::GUID,
};
#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<RASCONNW>() == 1388);
    assert!(std::mem::offset_of!(RASCONNW, hrasconn) == 4);
    assert!(std::mem::offset_of!(RASCONNW, szDeviceType) == 526);
    assert!(std::mem::offset_of!(RASCONNW, dwSubEntry) == 1340);
    assert!(std::mem::offset_of!(RASCONNW, guidEntry) == 1344);
    assert!(std::mem::offset_of!(RASCONNW, dwFlags) == 1360);
    assert!(std::mem::offset_of!(RASCONNW, guidCorrelationId) == 1372);
    assert!(size_of::<RASCONNSTATUSW>() == 608);
    assert!(std::mem::offset_of!(RASCONNSTATUSW, rasconnsubstate) == 604);
};
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid native RAS inventory evidence",
    )
}
fn guid(value: GUID) -> Option<String> {
    if value.data1 == 0 && value.data2 == 0 && value.data3 == 0 && value.data4 == [0; 8] {
        return None;
    }
    Some(format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        value.data1,
        value.data2,
        value.data3,
        value.data4[0],
        value.data4[1],
        value.data4[2],
        value.data4[3],
        value.data4[4],
        value.data4[5],
        value.data4[6],
        value.data4[7]
    ))
}
fn deviceType(units: [u16; 17]) -> io::Result<Option<String>> {
    let end = units
        .iter()
        .position(|unit| *unit == 0)
        .ok_or_else(invalid)?;
    if end == 0 {
        return Ok(None);
    }
    let value = String::from_utf16(&units[..end]).map_err(|_| invalid())?;
    if value.chars().any(char::is_control) {
        return Err(invalid());
    }
    Ok(Some(value))
}
fn enumerate(
    deadline: Instant,
    mut call: impl FnMut(&mut [RASCONNW], &mut u32, &mut u32) -> u32,
) -> io::Result<Vec<RASCONNW>> {
    let size = size_of::<RASCONNW>();
    let mut rows = vec![RASCONNW::default(); 1];
    for _ in 0..3 {
        remaining(deadline)?;
        let capacity = rows.len().checked_mul(size).ok_or_else(invalid)?;
        let mut bytes = u32::try_from(capacity).map_err(|_| invalid())?;
        let mut count = 0u32;
        rows[0].dwSize = size as u32;
        let status = call(&mut rows, &mut bytes, &mut count);
        if status != 0 && status != ERROR_BUFFER_TOO_SMALL {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        remaining(deadline)?;
        if status == ERROR_BUFFER_TOO_SMALL {
            let needed = (bytes as usize).div_ceil(size);
            if needed <= rows.len() || needed > 4096 {
                return Err(invalid());
            }
            rows = vec![RASCONNW::default(); needed];
            continue;
        }
        let count = count as usize;
        if count > rows.len()
            || bytes as usize > capacity
            || count
                .checked_mul(size)
                .is_none_or(|length| length > bytes as usize)
        {
            return Err(invalid());
        }
        rows.truncate(count);
        let mut seen = HashSet::new();
        for row in &rows {
            let handle = row.hrasconn;
            if handle.is_null() || !seen.insert(handle as usize) {
                return Err(invalid());
            }
        }
        return Ok(rows);
    }
    Err(io::Error::new(
        io::ErrorKind::WouldBlock,
        "RAS inventory kept growing beyond retry limit",
    ))
}
fn query(
    deadline: Instant,
    maxRecords: usize,
    enumerateCall: impl FnMut(&mut [RASCONNW], &mut u32, &mut u32) -> u32,
    mut statusCall: impl FnMut(HRASCONN) -> io::Result<RASCONNSTATUSW>,
) -> io::Result<windowsRasSnapshot> {
    let rows = enumerate(deadline, enumerateCall)?;
    let truncated = rows.len() > maxRecords;
    let mut connections = Vec::with_capacity(rows.len().min(maxRecords));
    for row in rows.iter().take(maxRecords) {
        remaining(deadline)?;
        let status = statusCall(row.hrasconn)?;
        remaining(deadline)?;
        // Packed enumeration fields are copied by value; no unaligned references escape.
        connections.push(windowsRasConnection {
            nativeDeviceType: deviceType(row.szDeviceType)?,
            nativeEntryGuid: guid(row.guidEntry),
            nativeCorrelationId: guid(row.guidCorrelationId),
            nativeSubEntry: row.dwSubEntry,
            nativeFlags: row.dwFlags,
            nativeState: status.rasconnstate,
            nativeSubstate: status.rasconnsubstate,
            nativeConnectionError: status.dwError,
        });
    }
    remaining(deadline)?;
    Ok(windowsRasSnapshot {
        connections,
        truncated,
    })
}
#[cfg(windows)]
pub(crate) fn read(deadline: Instant, maxRecords: usize) -> io::Result<windowsRasSnapshot> {
    use windows_sys::Win32::NetworkManagement::Rras::{RasEnumConnectionsW, RasGetConnectStatusW};
    query(
        deadline,
        maxRecords,
        |rows, bytes, count| unsafe { RasEnumConnectionsW(rows.as_mut_ptr(), bytes, count) },
        |handle| {
            let mut status = RASCONNSTATUSW::default();
            status.dwSize = size_of::<RASCONNSTATUSW>() as u32;
            let result = unsafe { RasGetConnectStatusW(handle, &mut status) };
            if result == 0 {
                Ok(status)
            } else {
                Err(io::Error::from_raw_os_error(result as i32))
            }
        },
    )
}
#[cfg(test)]
#[path = "../../../tests/support/ras.rs"]
mod checks;

#[cfg(feature = "vpnControl")]
fn selected(
    rows: &[RASCONNW],
    target: &crate::control::vpn::windowsRasVpnTarget,
) -> io::Result<HRASCONN> {
    let mut found = None;
    for row in rows {
        if guid(row.guidEntry)
            .is_some_and(|value| value.eq_ignore_ascii_case(&target.nativeEntryGuid))
            && guid(row.guidCorrelationId)
                .is_some_and(|value| value.eq_ignore_ascii_case(&target.nativeCorrelationId))
        {
            if deviceType(row.szDeviceType)?.as_deref() != Some("vpn") || found.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "RAS target is ambiguous or not a VPN",
                ));
            }
            found = Some(row.hrasconn);
        }
    }
    found.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "RAS VPN target absent"))
}
#[cfg(feature = "vpnControl")]
#[allow(non_camel_case_types)]
pub(crate) struct pendingDisconnect {
    handle: HRASCONN,
    complete: bool,
}
#[cfg(feature = "vpnControl")]
impl pendingDisconnect {
    fn pollWith(
        &mut self,
        deadline: Instant,
        mut status: impl FnMut(HRASCONN) -> u32,
    ) -> io::Result<bool> {
        remaining(deadline)?;
        if self.complete {
            return Ok(true);
        }
        let result = status(self.handle);
        if result == windows_sys::Win32::Foundation::ERROR_INVALID_HANDLE {
            self.complete = true;
        }
        if result != 0 && !self.complete {
            return Err(io::Error::from_raw_os_error(result as i32));
        }
        remaining(deadline)?;
        Ok(self.complete)
    }
    #[cfg(windows)]
    pub(crate) fn poll(&mut self, deadline: Instant) -> io::Result<bool> {
        self.pollWith(deadline, statusCode)
    }
}
#[cfg(feature = "vpnControl")]
fn disconnectWith(
    deadline: Instant,
    target: &crate::control::vpn::windowsRasVpnTarget,
    mut enumerateCall: impl FnMut(&mut [RASCONNW], &mut u32, &mut u32) -> u32,
    mut status: impl FnMut(HRASCONN) -> u32,
    hangup: impl FnOnce(HRASCONN) -> u32,
) -> io::Result<(pendingDisconnect, bool)> {
    crate::control::vpn::validateRas(target)?;
    let preflight = (|| {
        let handle = selected(&enumerate(deadline, &mut enumerateCall)?, target)?;
        remaining(deadline)?;
        let status = status(handle);
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        remaining(deadline)?;
        if selected(&enumerate(deadline, &mut enumerateCall)?, target)? != handle {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "RAS target changed during preflight",
            ));
        }
        Ok(handle)
    })();
    let handle = match preflight {
        Ok(handle) => handle,
        Err(error) => {
            crate::control::finishChange(deadline, Err(error), false, false)?;
            unreachable!()
        }
    };
    crate::control::finishChange(deadline, Ok(()), false, false)?;
    let result = hangup(handle);
    if result != 0 {
        crate::control::finishChange(
            deadline,
            Err(io::Error::from_raw_os_error(result as i32)),
            true,
            false,
        )?;
        unreachable!()
    }
    // Keep cleanup reachable even when the successful native call returned late.
    Ok((
        pendingDisconnect {
            handle,
            complete: false,
        },
        Instant::now() >= deadline,
    ))
}
#[cfg(all(windows, feature = "vpnControl"))]
fn statusCode(handle: HRASCONN) -> u32 {
    let mut status = RASCONNSTATUSW::default();
    status.dwSize = size_of::<RASCONNSTATUSW>() as u32;
    unsafe {
        windows_sys::Win32::NetworkManagement::Rras::RasGetConnectStatusW(handle, &mut status)
    }
}
#[cfg(all(windows, feature = "vpnControl"))]
pub(crate) fn disconnect(
    deadline: Instant,
    target: &crate::control::vpn::windowsRasVpnTarget,
) -> io::Result<(pendingDisconnect, bool)> {
    use windows_sys::Win32::NetworkManagement::Rras::{RasEnumConnectionsW, RasHangUpW};
    disconnectWith(
        deadline,
        target,
        |rows, bytes, count| unsafe { RasEnumConnectionsW(rows.as_mut_ptr(), bytes, count) },
        statusCode,
        |handle| unsafe { RasHangUpW(handle) },
    )
}
