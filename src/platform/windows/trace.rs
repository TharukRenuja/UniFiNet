//! Explicit ETW controller ownership, separate from real-time consumers and decoding.
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    io,
    mem::{offset_of, size_of},
    sync::Arc,
};
use windows_sys::{
    Win32::System::Diagnostics::Etw::{
        CONTROLTRACE_HANDLE, ControlTraceW, EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_CONTROL_STOP,
        EVENT_TRACE_FLAG_NETWORK_TCPIP, EVENT_TRACE_FLAG_NO_SYSCONFIG, EVENT_TRACE_PROPERTIES,
        EVENT_TRACE_REAL_TIME_MODE, EVENT_TRACE_SYSTEM_LOGGER_MODE, StartTraceW,
        WNODE_FLAG_TRACED_GUID,
    },
    core::GUID,
};
#[allow(non_upper_case_globals)]
const traceName: &str = "unifinet traffic observation";
#[repr(C)]
struct traceProperties {
    native: EVENT_TRACE_PROPERTIES,
    name: [u16; 64],
}
fn properties() -> Box<traceProperties> {
    let mut result = Box::new(traceProperties {
        native: EVENT_TRACE_PROPERTIES::default(),
        name: [0; 64],
    });
    result.native.Wnode.BufferSize = size_of::<traceProperties>() as u32;
    result.native.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    result.native.Wnode.Guid = GUID::from_u128(0x2c8860e4_0195_470a_9cb9_b1f746358946);
    result.native.LoggerNameOffset = offset_of!(traceProperties, name) as u32;
    for (slot, unit) in result.name.iter_mut().zip(traceName.encode_utf16()) {
        *slot = unit;
    }
    result
}
/// Native ETW counters/properties; buffer counts and event counts have different units.
/// Native u32 counter width is retained; this is not decoded-event coverage or a reset-proof delta.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct windowsTraceStatus {
    pub eventsLost: u32,
    pub logBuffersLost: u32,
    pub realTimeBuffersLost: u32,
    pub enabledFlags: u32,
    pub bufferSizeKb: u32,
    pub numberOfBuffers: u32,
}
/// Owns only a session successfully created by startWindowsTrace; never adopts an existing name.
/// Call stop explicitly to observe cleanup errors. Drop is best effort and is not crash cleanup.
/// Do not stop/drop from DllMain. Native calls have no installed hard deadline.
pub struct windowsTraceController {
    handle: Option<CONTROLTRACE_HANDLE>,
    pub(super) owner: Arc<()>,
}
/// Explicitly starts one named, real-time network system logger. Requires native authorization;
/// no automatic elevation, ETL file, service installation or orphan-session takeover.
/// Requests 16KiB buffers, minimum 2/maximum 8 and a one-second flush interval; native effective
/// resources are queried separately. A consumer is not started; events may be lost before it attaches.
pub fn startWindowsTrace() -> io::Result<windowsTraceController> {
    let mut buffer = properties();
    buffer.native.Wnode.ClientContext = 1;
    buffer.native.LogFileMode = EVENT_TRACE_SYSTEM_LOGGER_MODE | EVENT_TRACE_REAL_TIME_MODE;
    buffer.native.EnableFlags = EVENT_TRACE_FLAG_NETWORK_TCPIP | EVENT_TRACE_FLAG_NO_SYSCONFIG;
    buffer.native.BufferSize = 16;
    buffer.native.MinimumBuffers = 2;
    buffer.native.MaximumBuffers = 8;
    buffer.native.FlushTimer = 1;
    let mut handle = CONTROLTRACE_HANDLE::default();
    let status = unsafe { StartTraceW(&mut handle, buffer.name.as_ptr(), &mut buffer.native) };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(windowsTraceController {
        handle: Some(handle),
        owner: Arc::new(()),
    })
}
impl windowsTraceController {
    /// Stable native name for an explicitly managed external consumer; not an authorization token.
    pub fn loggerName(&self) -> &'static str {
        traceName
    }
    /// Queries only this owned handle; no lookup or adoption by name.
    pub fn readStatus(&mut self) -> io::Result<windowsTraceStatus> {
        let handle = self.handle.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Windows trace controller is stopped",
            )
        })?;
        let mut buffer = properties();
        let status = unsafe {
            ControlTraceW(
                handle,
                std::ptr::null(),
                &mut buffer.native,
                EVENT_TRACE_CONTROL_QUERY,
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(nativeStatus(&buffer.native))
    }
    /// Idempotent after a successful stop. Failure retains ownership so explicit retry is possible.
    pub fn stop(&mut self) -> io::Result<()> {
        self.stopWithStatus().map(|_| ())
    }
    /// Returns native stop-time statistics when this call stops the session. None means it
    /// was already stopped, not zero loss. Consumer callback quiescence remains separate.
    pub fn stopWithStatus(&mut self) -> io::Result<Option<windowsTraceStatus>> {
        let Some(handle) = self.handle else {
            return Ok(None);
        };
        let mut buffer = properties();
        let status = unsafe {
            ControlTraceW(
                handle,
                std::ptr::null(),
                &mut buffer.native,
                EVENT_TRACE_CONTROL_STOP,
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        self.handle = None;
        Ok(Some(nativeStatus(&buffer.native)))
    }
}
fn nativeStatus(native: &EVENT_TRACE_PROPERTIES) -> windowsTraceStatus {
    windowsTraceStatus {
        eventsLost: native.EventsLost,
        logBuffersLost: native.LogBuffersLost,
        realTimeBuffersLost: native.RealTimeBuffersLost,
        enabledFlags: native.EnableFlags,
        bufferSizeKb: native.BufferSize,
        numberOfBuffers: native.NumberOfBuffers,
    }
}
impl Drop for windowsTraceController {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
#[cfg(test)]
pub(super) fn stopped() -> windowsTraceController {
    windowsTraceController {
        handle: None,
        owner: Arc::new(()),
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn controllerPropertiesFitNativeBufferWithoutFileOutput() {
        let buffer = properties();
        assert_eq!(offset_of!(traceProperties, native), 0);
        assert_eq!(
            buffer.native.Wnode.BufferSize as usize,
            size_of::<traceProperties>()
        );
        assert_eq!(
            buffer.native.LoggerNameOffset as usize,
            offset_of!(traceProperties, name)
        );
        let length = traceName.encode_utf16().count();
        assert!(length < buffer.name.len());
        assert_eq!(buffer.name[length], 0);
        assert_eq!(
            String::from_utf16(&buffer.name[..length]).unwrap(),
            traceName
        );
        assert_eq!(buffer.native.LogFileNameOffset, 0);
    }
    #[test]
    fn stoppedControllerNeedsNoNativeStopAndRejectsQuery() {
        let mut controller = stopped();
        assert_eq!(
            controller.readStatus().unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        controller.stop().unwrap();
        assert!(controller.stopWithStatus().unwrap().is_none());
        controller.stop().unwrap();
    }
}
