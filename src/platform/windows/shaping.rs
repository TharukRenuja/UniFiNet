//! qWAVE connected TCP/UDP flow shaping; not interface/process-wide policy.
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    io,
    net::{TcpStream, UdpSocket},
    os::windows::io::{AsRawSocket, AsSocket, BorrowedSocket},
    ptr,
};
use windows_sys::Win32::{Foundation::HANDLE, NetworkManagement::QoS::*};
#[derive(Debug)]
pub struct windowsShapingError {
    pub nativeCode: Option<i32>,
    pub cleanupCode: Option<i32>,
}
impl std::fmt::Display for windowsShapingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Windows shaping setup failed; inspect native and cleanup codes")
    }
}
impl std::error::Error for windowsShapingError {}
/// Retains socket borrow and owned qWAVE handle; do not reconnect the socket while active.
/// Drop cleanup is best effort. Call finish explicitly to observe native cleanup failure.
pub struct windowsSocketShaper<'a> {
    handle: HANDLE,
    socket: BorrowedSocket<'a>,
}
impl windowsSocketShaper<'_> {
    pub fn finish(&mut self) -> io::Result<()> {
        self.finishWith(QOSCloseHandle)
    }
    fn finishWith(&mut self, close: unsafe extern "system" fn(HANDLE) -> i32) -> io::Result<()> {
        if self.handle.is_null() {
            return Ok(());
        }
        if unsafe { close(self.handle) } == 0 {
            return Err(io::Error::last_os_error());
        }
        self.handle = ptr::null_mut();
        Ok(())
    }
}
impl Drop for windowsSocketShaper<'_> {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}
fn rate(bits: u64) -> io::Result<QOS_FLOWRATE_OUTGOING> {
    if bits == 0 || bits > 8_000_000_000_000 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid IP bits-per-second rate",
        ));
    }
    Ok(QOS_FLOWRATE_OUTGOING {
        Bandwidth: bits,
        ShapingBehavior: QOSShapeOnly,
        Reason: QOSFlowRateNotApplicable,
    })
}
/// Shape one already-connected UDP socket, in IP bits/second including headers.
/// Nonadaptive best-effort flow; no path bandwidth experiments or explicit elevation/service control.
/// Native service/policy/availability failures are returned; no local pacing fallback.
/// Synchronous native calls can block. Acceptance is not measured effective throughput.
pub fn shapeWindowsUdp(
    socket: &UdpSocket,
    rateBitsPerSecond: u64,
) -> io::Result<windowsSocketShaper<'_>> {
    rate(rateBitsPerSecond)?;
    socket.peer_addr()?;
    shape(socket.as_socket(), rateBitsPerSecond)
}
/// Shape one connected TCP stream using the same qWAVE IP-rate and cleanup semantics.
pub fn shapeWindowsTcp(
    socket: &TcpStream,
    rateBitsPerSecond: u64,
) -> io::Result<windowsSocketShaper<'_>> {
    rate(rateBitsPerSecond)?;
    socket.peer_addr()?;
    shape(socket.as_socket(), rateBitsPerSecond)
}
fn shape(
    socket: BorrowedSocket<'_>,
    rateBitsPerSecond: u64,
) -> io::Result<windowsSocketShaper<'_>> {
    let outgoing = rate(rateBitsPerSecond)?;
    let mut handle = ptr::null_mut();
    if unsafe {
        QOSCreateHandle(
            &QOS_VERSION {
                MajorVersion: 1,
                MinorVersion: 0,
            },
            &mut handle,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut owned = windowsSocketShaper { handle, socket };
    let result = (|| {
        let mut flow = 0;
        if unsafe {
            QOSAddSocketToFlow(
                handle,
                owned.socket.as_raw_socket() as usize,
                ptr::null(),
                QOSTrafficTypeBestEffort,
                QOS_NON_ADAPTIVE_FLOW,
                &mut flow,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if flow == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Missing native QoS flow",
            ));
        }
        if unsafe {
            QOSSetFlow(
                handle,
                flow,
                QOSSetOutgoingRate,
                std::mem::size_of_val(&outgoing) as u32,
                (&outgoing as *const QOS_FLOWRATE_OUTGOING).cast(),
                0,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })();
    if let Err(error) = result {
        let cleanupCode = owned.finish().err().and_then(|e| e.raw_os_error());
        return Err(io::Error::new(
            error.kind(),
            windowsShapingError {
                nativeCode: error.raw_os_error(),
                cleanupCode,
            },
        ));
    }
    Ok(owned)
}
#[cfg(test)]
mod checks {
    use super::*;
    #[allow(non_upper_case_globals)]
    static closeCalls: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    unsafe extern "system" fn closeFake(_: HANDLE) -> i32 {
        if closeCalls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            unsafe { windows_sys::Win32::Foundation::SetLastError(5) };
            0
        } else {
            1
        }
    }
    #[test]
    fn failedCloseRetainsHandleThenSuccessIsIdempotent() {
        use std::sync::atomic::Ordering;
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        closeCalls.store(0, Ordering::SeqCst);
        let mut guard = windowsSocketShaper {
            handle: std::ptr::dangling_mut::<u8>().cast(),
            socket: socket.as_socket(),
        };
        assert_eq!(
            guard.finishWith(closeFake).unwrap_err().raw_os_error(),
            Some(5)
        );
        assert!(!guard.handle.is_null());
        guard.finishWith(closeFake).unwrap();
        assert!(guard.handle.is_null());
        guard.finishWith(closeFake).unwrap();
        drop(guard);
        assert_eq!(closeCalls.load(Ordering::SeqCst), 2);
    }
    #[test]
    fn selectedNativeRateFields() {
        assert!(rate(0).is_err());
        assert!(rate(u64::MAX).is_err());
        let value = rate(123456).unwrap();
        assert_eq!(value.Bandwidth, 123456);
        assert_eq!(value.ShapingBehavior, QOSShapeOnly);
        assert_eq!(value.Reason, QOSFlowRateNotApplicable);
    }
}

/// Compatibility alias for the initial UDP-only API.
pub type windowsUdpShaper<'a> = windowsSocketShaper<'a>;
