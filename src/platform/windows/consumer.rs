//! Caller-driven real-time consumer with independent cancellation ownership.
#![allow(non_snake_case, non_camel_case_types)]
pub use super::callbacks::windowsTracePhase;
use super::{
    callbacks::context,
    trace::{windowsTraceController, windowsTraceStatus},
};
use crate::observe::traffic::{decodeWindowsFlowEvent, decodedFlowEvent, providerLosses};
use std::{
    cell::UnsafeCell,
    io,
    sync::{Arc, Mutex, TryLockError},
};
use windows_sys::Win32::{
    Foundation::{ERROR_CANCELLED, ERROR_CTX_CLOSE_PENDING},
    System::Diagnostics::Etw::{
        CloseTrace, EVENT_RECORD, EVENT_TRACE_LOGFILEW, OpenTraceW,
        PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE,
        ProcessTrace,
    },
};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum windowsTraceClose {
    closed,
    pending,
    alreadyClosed,
}
/// Closing delivery does not free callback state or stop the controller session.
#[derive(Clone)]
pub struct windowsTraceCancellation {
    handle: Arc<Mutex<Option<PROCESSTRACE_HANDLE>>>,
    context: Arc<context>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct windowsDecodeCounts {
    pub eventsDelivered: u64,
    pub unsupportedEvents: u64,
    pub decodeFailures: u64,
}
impl windowsTraceCancellation {
    /// Processing phase only; finished is not a coverage or flow-buffer health guarantee.
    /// notStarted also includes a consumer closed before processing was entered.
    pub fn readPhase(&self) -> windowsTracePhase {
        self.context.readPhase()
    }

    /// Point-in-time counts, not liveness or completion evidence. Never waits for a handler.
    pub fn readDecodeCounts(&self) -> io::Result<windowsDecodeCounts> {
        let [eventsDelivered, unsupportedEvents, decodeFailures] = self.context.readCounts()?;
        Ok(windowsDecodeCounts {
            eventsDelivered,
            unsupportedEvents,
            decodeFailures,
        })
    }

    pub fn close(&self) -> io::Result<windowsTraceClose> {
        let mut handle = match self.handle.try_lock() {
            Ok(handle) => handle,
            Err(TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "Windows trace close is already in progress",
                ));
            }
            Err(TryLockError::Poisoned(_)) => {
                return Err(io::Error::other("Windows trace close state is poisoned"));
            }
        };
        let Some(native) = *handle else {
            return Ok(windowsTraceClose::alreadyClosed);
        };
        let status = unsafe { CloseTrace(native) };
        let outcome = match status {
            0 => windowsTraceClose::closed,
            ERROR_CTX_CLOSE_PENDING => windowsTraceClose::pending,
            _ => return Err(io::Error::from_raw_os_error(status as i32)),
        };
        *handle = None;
        Ok(outcome)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct windowsTraceCompletion {
    /// Number delivered to the handler, including Unsupported/decode error outcomes.
    pub eventsDelivered: u64,
    /// Unsupported headers without a native error code.
    pub unsupportedEvents: u64,
    /// Decoder errors, including native errors mapped to Unsupported.
    pub decodeFailures: u64,
    pub handlerRequestedStop: bool,
    pub nativeStatus: u32,
}
impl windowsDecodeCounts {
    /// Join a live count snapshot with status from the same owned controller session.
    /// The caller must supply matching status; native counts cover the session,
    /// while decoding counts cover only this consumer's processing run.
    pub fn lossReport(&self, status: &windowsTraceStatus) -> providerLosses {
        providerLosses::windowsEtw {
            eventsLost: u64::from(status.eventsLost),
            logBuffersLost: u64::from(status.logBuffersLost),
            realTimeBuffersLost: u64::from(status.realTimeBuffersLost),
            unsupportedEvents: self.unsupportedEvents,
            decodeFailures: self.decodeFailures,
        }
    }
}
impl windowsTraceCompletion {
    /// Join completed counts with status from the same owned controller session.
    /// Native and decoder counts may cover different intervals; no session match is validated.
    pub fn lossReport(&self, status: &windowsTraceStatus) -> providerLosses {
        windowsDecodeCounts {
            eventsDelivered: self.eventsDelivered,
            unsupportedEvents: self.unsupportedEvents,
            decodeFailures: self.decodeFailures,
        }
        .lossReport(status)
    }
}
/// Open and process on the caller's chosen thread. No hidden worker/runtime is started.
/// Keep handlers short; slow/blocked handlers can stall cancellation and increase native loss.
pub struct windowsTraceConsumer {
    context: Arc<context>,
    cancellation: windowsTraceCancellation,
    processed: bool,
    // Retain native input storage until processing and cleanup finish.
    #[allow(dead_code)]
    logfile: Arc<UnsafeCell<EVENT_TRACE_LOGFILEW>>,
    #[allow(dead_code)]
    loggerName: Vec<u16>,
}
unsafe extern "system" fn onEvent(event: *mut EVENT_RECORD) {
    let Some(event) = (unsafe { event.as_ref() }) else {
        return;
    };
    let Some(context) = (unsafe { (event.UserContext as *const context).as_ref() }) else {
        return;
    };
    context.deliver(|index| unsafe { decodeWindowsFlowEvent(event, index) });
}
unsafe extern "system" fn onBuffer(logfile: *mut EVENT_TRACE_LOGFILEW) -> u32 {
    let Some(logfile) = (unsafe { logfile.as_ref() }) else {
        return 0;
    };
    let Some(context) = (unsafe { (logfile.Context as *const context).as_ref() }) else {
        return 0;
    };
    u32::from(context.canContinue())
}
/// Opens a consumer for the explicit controller's stable name after checking its owned status.
/// Opening by native name is not a cryptographic/session-pinning guarantee against another
/// privileged controller. The host owns authorization and lifecycle isolation.
/// Handler true continues; false requests stop at a buffer boundary. No queue/aggregation is
/// supplied. Handler panics stop processing and become errors; one panic payload is leaked to
/// prevent a panicking payload destructor from unwinding across the native callback ABI.
pub fn openWindowsTraceConsumer(
    controller: &mut windowsTraceController,
    handler: impl FnMut(io::Result<decodedFlowEvent>) -> bool + Send + 'static,
) -> io::Result<windowsTraceConsumer> {
    controller.readStatus()?;
    let mut loggerName: Vec<u16> = controller
        .loggerName()
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let context = Arc::new(context::new(handler));
    // Foreign APIs retain pointers; avoid unique Box borrows and permit native in/out writes.
    let logfile = Arc::new(UnsafeCell::new(EVENT_TRACE_LOGFILEW::default()));
    unsafe {
        (*logfile.get()).LoggerName = loggerName.as_mut_ptr();
        (*logfile.get()).Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_EVENT_RECORD | PROCESS_TRACE_MODE_REAL_TIME;
        (*logfile.get()).Anonymous2.EventRecordCallback = Some(onEvent);
        (*logfile.get()).BufferCallback = Some(onBuffer);
        (*logfile.get()).Context = Arc::as_ptr(&context).cast_mut().cast();
    }
    let handle = unsafe { OpenTraceW(logfile.get()) };
    if handle.Value == usize::MAX as u64 {
        return Err(io::Error::last_os_error());
    }
    Ok(windowsTraceConsumer {
        context: context.clone(),
        cancellation: windowsTraceCancellation {
            handle: Arc::new(Mutex::new(Some(handle))),
            context,
        },
        processed: false,
        logfile,
        loggerName,
    })
}
impl windowsTraceConsumer {
    pub fn cancellation(&self) -> windowsTraceCancellation {
        self.cancellation.clone()
    }
    /// Processes once, blocking the caller until native processing ends. Close from another
    /// thread or return false from the handler. There is no installed hard deadline, forced
    /// handler cancellation, native-order guarantee or automatic retry after early close.
    pub fn process(&mut self) -> io::Result<windowsTraceCompletion> {
        if self.processed {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Windows trace consumer processes only once",
            ));
        }
        let handle = match self.cancellation.handle.try_lock() {
            Ok(handle) => (*handle).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "Windows trace consumer is closed",
                )
            })?,
            Err(TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "Windows trace close is in progress",
                ));
            }
            Err(TryLockError::Poisoned(_)) => {
                return Err(io::Error::other("Windows trace close state is poisoned"));
            }
        };
        self.processed = true;
        self.context.beginProcessing();
        let result = (|| {
            let status = unsafe { ProcessTrace(&handle, 1, std::ptr::null(), std::ptr::null()) };
            let (eventsDelivered, handlerRequestedStop, unsupportedEvents, decodeFailures) =
                self.context.finish().map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!("{error}; ProcessTrace status={status}"),
                    )
                })?;
            if status != 0 && !(status == ERROR_CANCELLED && handlerRequestedStop) {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
            Ok(windowsTraceCompletion {
                eventsDelivered,
                unsupportedEvents,
                decodeFailures,
                handlerRequestedStop,
                nativeStatus: status,
            })
        })();
        self.context.endProcessing(result.is_ok());
        result
    }

    pub fn close(&self) -> io::Result<windowsTraceClose> {
        self.cancellation.close()
    }
}
impl Drop for windowsTraceConsumer {
    fn drop(&mut self) {
        let _ = self.cancellation.close();
    }
}
#[cfg(test)]
pub(super) fn closed() -> windowsTraceCancellation {
    windowsTraceCancellation {
        handle: Arc::new(Mutex::new(None)),
        context: Arc::new(context::new(|_| true)),
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn lossReportPreservesDistinctUnitsAndNativeWidth() {
        let completion = windowsTraceCompletion {
            eventsDelivered: 19,
            unsupportedEvents: 7,
            decodeFailures: 3,
            handlerRequestedStop: false,
            nativeStatus: 0,
        };
        let status = windowsTraceStatus {
            eventsLost: u32::MAX,
            logBuffersLost: 2,
            realTimeBuffersLost: 5,
            enabledFlags: 0,
            bufferSizeKb: 16,
            numberOfBuffers: 2,
        };
        let live = windowsDecodeCounts {
            eventsDelivered: completion.eventsDelivered,
            unsupportedEvents: completion.unsupportedEvents,
            decodeFailures: completion.decodeFailures,
        };
        assert_eq!(live.lossReport(&status), completion.lossReport(&status));
        assert_eq!(
            completion.lossReport(&status),
            providerLosses::windowsEtw {
                eventsLost: u64::from(u32::MAX),
                logBuffersLost: 2,
                realTimeBuffersLost: 5,
                unsupportedEvents: 7,
                decodeFailures: 3,
            }
        );
    }
    #[test]
    fn closedCancellationIsIdempotentWithoutNativeCalls() {
        fn requireSendSync<value: Send + Sync>() {}
        requireSendSync::<windowsTraceCancellation>();
        let cancellation = closed();
        assert_eq!(
            cancellation.close().unwrap(),
            windowsTraceClose::alreadyClosed
        );
        assert_eq!(
            cancellation.clone().close().unwrap(),
            windowsTraceClose::alreadyClosed
        );
    }
}
