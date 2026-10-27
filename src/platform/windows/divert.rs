//! WinDivert 2.x explicit no-install diagnostics and outbound packet quota worker.
#![allow(non_snake_case, non_camel_case_types)]
use crate::diagnostics::driver::{packetDriverVersion, validateDriverPath};
use std::{
    ffi::{CStr, c_void},
    io,
    os::windows::ffi::OsStrExt,
    path::Path,
    ptr,
};
use windows_sys::Win32::{
    Foundation::{FreeLibrary, HMODULE, INVALID_HANDLE_VALUE},
    System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
        LoadLibraryExW,
    },
};
type openApi = unsafe extern "C" fn(*const i8, i32, i16, u64) -> *mut c_void;
type closeApi = unsafe extern "C" fn(*mut c_void) -> i32;
type parameterApi = unsafe extern "C" fn(*mut c_void, i32, *mut u64) -> i32;
struct library(HMODULE);
impl Drop for library {
    fn drop(&mut self) {
        unsafe {
            FreeLibrary(self.0);
        }
    }
}
struct api {
    open: openApi,
    close: closeApi,
    parameter: parameterApi,
    library: library,
}
impl api {
    fn load(path: &Path) -> io::Result<Self> {
        let mut name = path
            .as_os_str()
            .encode_wide()
            .take(32767)
            .collect::<Vec<_>>();
        validateDriverPath(&name)?;
        name.push(0);
        let module = unsafe {
            LoadLibraryExW(
                name.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }
        let guard = library(module);
        macro_rules! symbol {
            ($name:literal,$kind:ty) => {{
                let address = unsafe {
                    GetProcAddress(
                        module,
                        CStr::from_bytes_with_nul($name).unwrap().as_ptr().cast(),
                    )
                }
                .ok_or_else(io::Error::last_os_error)?;
                unsafe {
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, $kind>(address)
                }
            }};
        }
        Ok(Self {
            open: symbol!(b"WinDivertOpen\0", openApi),
            close: symbol!(b"WinDivertClose\0", closeApi),
            parameter: symbol!(b"WinDivertGetParam\0", parameterApi),
            library: guard,
        })
    }
}
struct session {
    handle: Option<*mut c_void>,
    api: api,
}
impl session {
    fn parameter(&self, index: i32) -> io::Result<u64> {
        let mut value = 0;
        if unsafe {
            (self.api.parameter)(
                self.handle.expect("open diagnostic session"),
                index,
                &mut value,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(value)
    }
    fn close(mut self) -> io::Result<()> {
        self.closeNow()
    }
    fn closeNow(&mut self) -> io::Result<()> {
        let Some(handle) = self.handle.take() else {
            return Ok(());
        };
        if unsafe { (self.api.close)(handle) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
impl Drop for session {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            unsafe {
                (self.api.close)(handle);
            }
        }
    }
}
pub(crate) fn probe(path: &Path) -> io::Result<packetDriverVersion> {
    super::firewall::requireNonImpersonated()?;
    let api = api::load(path)?;
    let handle = unsafe { (api.open)(c"false".as_ptr(), 0, 0, 0x10) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let session = session {
        handle: Some(handle),
        api,
    };
    let version = packetDriverVersion {
        major: session.parameter(3)?,
        minor: session.parameter(4)?,
    };
    if version.major != 2 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Only WinDivert driver major version 2 is supported",
        ));
    }
    session.close()?;
    Ok(version)
}

#[repr(C, align(8))]
struct packetAddress([u8; 80]);
struct receiveBuffers {
    packet: Vec<u8>,
    address: packetAddress,
    addressLength: u32,
    received: u32,
    overlapped: windows_sys::Win32::System::IO::OVERLAPPED,
}
struct event(windows_sys::Win32::Foundation::HANDLE);
impl Drop for event {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}
struct receiveOperation<'a> {
    session: &'a session,
    buffers: &'a mut receiveBuffers,
    event: &'a event,
    pending: bool,
}
impl receiveOperation<'_> {
    fn complete(&mut self) -> io::Result<u32> {
        use windows_sys::Win32::{
            Foundation::ERROR_IO_INCOMPLETE, System::IO::GetOverlappedResult,
        };
        loop {
            let mut count = 0;
            let result = unsafe {
                GetOverlappedResult(
                    self.session.handle.expect("owned live session"),
                    &self.buffers.overlapped,
                    &mut count,
                    1,
                )
            };
            if result != 0 {
                self.pending = false;
                return Ok(count);
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_IO_INCOMPLETE as i32) {
                continue;
            }
            // Live owned handles/storage make this a completed I/O status, not early cancellation.
            self.pending = false;
            return Err(error);
        }
    }
    fn cancelAndDrain(&mut self) -> io::Result<u32> {
        // Cancellation may race completion or fail; storage stays owned until the wait completes.
        unsafe {
            windows_sys::Win32::System::IO::CancelIoEx(
                self.session.handle.expect("owned live session"),
                &self.buffers.overlapped,
            );
        }
        self.complete()
    }
}
impl Drop for receiveOperation<'_> {
    fn drop(&mut self) {
        if self.pending {
            let _ = self.cancelAndDrain();
        }
    }
}
type receiveApi = unsafe extern "C" fn(
    *mut c_void,
    *mut c_void,
    u32,
    *mut u32,
    u64,
    *mut c_void,
    *mut u32,
    *mut windows_sys::Win32::System::IO::OVERLAPPED,
) -> i32;
pub(crate) fn probeCancellation(path: &Path, milliseconds: u32) -> io::Result<std::time::Duration> {
    use windows_sys::Win32::{
        Foundation::{ERROR_IO_PENDING, ERROR_OPERATION_ABORTED, WAIT_OBJECT_0, WAIT_TIMEOUT},
        System::Threading::{CreateEventW, WaitForSingleObject},
    };
    super::firewall::requireNonImpersonated()?;
    let api = api::load(path)?;
    let address = unsafe { GetProcAddress(api.library.0, c"WinDivertRecvEx".as_ptr().cast()) }
        .ok_or_else(io::Error::last_os_error)?;
    let receive =
        unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, receiveApi>(address) };
    let handle = unsafe { (api.open)(c"false".as_ptr(), 0, 0, 0x10) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let session = session {
        handle: Some(handle),
        api,
    };
    if session.parameter(3)? != 2 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Only WinDivert driver major version 2 is supported",
        ));
    }
    let nativeEvent = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if nativeEvent.is_null() {
        return Err(io::Error::last_os_error());
    }
    let completionEvent = event(nativeEvent);
    let mut buffers = Box::new(receiveBuffers {
        packet: vec![0; 65575],
        address: packetAddress([0; 80]),
        addressLength: 80,
        received: 0,
        overlapped: unsafe { std::mem::zeroed() },
    });
    buffers.overlapped.hEvent = completionEvent.0;
    let mut operation = receiveOperation {
        session: &session,
        buffers: &mut buffers,
        event: &completionEvent,
        pending: false,
    };
    let started = std::time::Instant::now();
    let data = &mut operation.buffers;
    let submitted = unsafe {
        receive(
            handle,
            data.packet.as_mut_ptr().cast(),
            data.packet.len() as u32,
            &mut data.received,
            0,
            (&mut data.address as *mut packetAddress).cast(),
            &mut data.addressLength,
            &mut data.overlapped,
        )
    };
    if submitted != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "False-filter receive completed unexpectedly",
        ));
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
        return Err(error);
    }
    operation.pending = true;
    let waited = unsafe { WaitForSingleObject(operation.event.0, milliseconds) };
    if waited != WAIT_TIMEOUT {
        let failure = if waited == WAIT_OBJECT_0 {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "False-filter receive signaled unexpectedly",
            )
        } else {
            io::Error::last_os_error()
        };
        let _ = operation.cancelAndDrain();
        return Err(failure);
    }
    let result = operation.cancelAndDrain();
    drop(operation);
    session.close()?;
    match result {
        Err(error) if error.raw_os_error() == Some(ERROR_OPERATION_ABORTED as i32) => {
            Ok(started.elapsed())
        }
        Err(error) => Err(error),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "False-filter cancellation completed without aborted status",
        )),
    }
}
#[cfg(test)]
mod cancellationChecks {
    use super::*;
    #[test]
    #[ignore = "Explicit trusted DLL, installed driver and authorized Windows caller only"]
    fn nativeFalseFilterCancellationAcknowledgesCompletion() {
        assert_eq!(
            std::env::var("unifinetDivertProbe").as_deref(),
            Ok("approved")
        );
        let path =
            std::env::var_os("unifinetTrustedDivertDll").expect("explicit trusted DLL required");
        probeCancellation(Path::new(&path), 10).unwrap();
    }
}

impl Drop for receiveBuffers {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.packet.zeroize();
        self.address.0.zeroize();
    }
}
impl receiveOperation<'_> {
    fn receiveOne(&mut self, receive: receiveApi, milliseconds: u32) -> io::Result<Option<u32>> {
        use windows_sys::Win32::{
            Foundation::{ERROR_IO_PENDING, ERROR_OPERATION_ABORTED, WAIT_OBJECT_0, WAIT_TIMEOUT},
            System::Threading::{ResetEvent, WaitForSingleObject},
        };
        if self.pending {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Packet request already pending",
            ));
        }
        if unsafe { ResetEvent(self.event.0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let data = &mut self.buffers;
        data.address = packetAddress([0; 80]);
        data.addressLength = 80;
        data.received = 0;
        data.overlapped = unsafe { std::mem::zeroed() };
        data.overlapped.hEvent = self.event.0;
        let submitted = unsafe {
            receive(
                self.session.handle.expect("owned packet session"),
                data.packet.as_mut_ptr().cast(),
                data.packet.len() as u32,
                &mut data.received,
                0,
                (&mut data.address as *mut packetAddress).cast(),
                &mut data.addressLength,
                &mut data.overlapped,
            )
        };
        if submitted != 0 {
            return Ok(Some(data.received));
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
            return Err(error);
        }
        self.pending = true;
        match unsafe { WaitForSingleObject(self.event.0, milliseconds) } {
            WAIT_OBJECT_0 => self.complete().map(Some),
            WAIT_TIMEOUT => match self.cancelAndDrain() {
                Err(error) if error.raw_os_error() == Some(ERROR_OPERATION_ABORTED as i32) => {
                    Ok(None)
                }
                result => result.map(Some),
            },
            _ => {
                let error = io::Error::last_os_error();
                let _ = self.cancelAndDrain();
                Err(error)
            }
        }
    }
}
type sendApi =
    unsafe extern "C" fn(*mut c_void, *const c_void, u32, *mut u32, *const c_void) -> i32;
type setParameterApi = unsafe extern "C" fn(*mut c_void, i32, u64) -> i32;
pub(crate) struct quotaSession {
    session: session,
    buffers: Box<receiveBuffers>,
    event: event,
    receive: receiveApi,
    send: sendApi,
    pub(crate) state: crate::control::packetQuota::packetQuotaState,
}
impl quotaSession {
    pub(crate) fn open(
        path: &Path,
        state: crate::control::packetQuota::packetQuotaState,
    ) -> io::Result<Self> {
        use windows_sys::Win32::System::Threading::CreateEventW;
        super::firewall::requireNonImpersonated()?;
        let api = api::load(path)?;
        macro_rules! resolve {
            ($name:literal,$kind:ty) => {{
                let pointer = unsafe {
                    GetProcAddress(
                        api.library.0,
                        CStr::from_bytes_with_nul($name).unwrap().as_ptr().cast(),
                    )
                }
                .ok_or_else(io::Error::last_os_error)?;
                unsafe {
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, $kind>(pointer)
                }
            }};
        }
        let receive = resolve!(b"WinDivertRecvEx\0", receiveApi);
        let send = resolve!(b"WinDivertSend\0", sendApi);
        let setParameter = resolve!(b"WinDivertSetParam\0", setParameterApi);
        let nativeEvent = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if nativeEvent.is_null() {
            return Err(io::Error::last_os_error());
        }
        let completionEvent = event(nativeEvent);
        let buffers = Box::new(receiveBuffers {
            packet: vec![0; 65575],
            address: packetAddress([0; 80]),
            addressLength: 80,
            received: 0,
            overlapped: unsafe { std::mem::zeroed() },
        });
        let handle = unsafe { (api.open)(c"outbound".as_ptr(), 0, 0, 0x10) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let session = session {
            handle: Some(handle),
            api,
        };
        if session.parameter(3)? != 2 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Only WinDivert driver major version 2 is supported",
            ));
        }
        for (parameter, value) in [(0, 128u64), (1, 1000), (2, 1024 * 1024)] {
            if unsafe { setParameter(handle, parameter, value) } == 0 {
                return Err(io::Error::last_os_error());
            }
            if session.parameter(parameter)? != value {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Packet driver did not retain queue bounds",
                ));
            }
        }
        Ok(Self {
            session,
            buffers,
            event: completionEvent,
            receive,
            send,
            state,
        })
    }
    pub(crate) fn close(&mut self) -> io::Result<()> {
        if self.session.handle.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Packet scope was previously closed; acknowledgement unavailable",
            ));
        }
        self.session.closeNow()
    }
    pub(crate) fn requireOpen(&self) -> io::Result<()> {
        super::firewall::requireNonImpersonated()?;
        if self.session.handle.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Packet quota session is closed",
            ));
        }
        Ok(())
    }
    pub(crate) fn process(
        &mut self,
        milliseconds: u32,
    ) -> io::Result<crate::control::windowsPacket::packetStep> {
        let result = self.processInner(milliseconds);
        use zeroize::Zeroize;
        match &result {
            Ok(crate::control::windowsPacket::packetStep::reinjected { packetBytes })
            | Ok(crate::control::windowsPacket::packetStep::dropped { packetBytes, .. }) => {
                self.buffers.packet[..*packetBytes as usize].zeroize();
            }
            _ => self.buffers.packet.as_mut_slice().zeroize(),
        }
        if result.is_err() {
            let _ = self.session.closeNow();
        }
        result
    }
    fn processInner(
        &mut self,
        milliseconds: u32,
    ) -> io::Result<crate::control::windowsPacket::packetStep> {
        use crate::control::{
            flows::flowDirection,
            packetQuota::packetQuotaDecision,
            windowsPacket::{packetDropCause, packetStep},
        };
        self.requireOpen()?;
        let started = std::time::Instant::now();
        let received = {
            let mut operation = receiveOperation {
                session: &self.session,
                buffers: &mut self.buffers,
                event: &self.event,
                pending: false,
            };
            operation.receiveOne(self.receive, milliseconds)?
        };
        let Some(count) = received else {
            return Ok(packetStep::idle);
        };
        if count == 0
            || count as usize > self.buffers.packet.len()
            || self.buffers.addressLength != 80
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Packet driver returned an invalid frame boundary",
            ));
        }
        if started.elapsed() > std::time::Duration::from_millis(u64::from(milliseconds)) {
            return Ok(packetStep::dropped {
                packetBytes: count,
                cause: packetDropCause::receiveDeadline,
            });
        }
        let packet = &self.buffers.packet[..count as usize];
        if !super::divertModel::supportsOutbound(&self.buffers.address.0, packet) {
            return Ok(packetStep::dropped {
                packetBytes: count,
                cause: packetDropCause::nativeMetadata,
            });
        }
        if self.state.decide(Some(flowDirection::outbound), packet) == packetQuotaDecision::drop {
            return Ok(packetStep::dropped {
                packetBytes: count,
                cause: packetDropCause::policy,
            });
        }
        let mut sent = 0;
        // Forward unmodified packet/address checksum metadata, as required by WinDivertSend.
        if unsafe {
            (self.send)(
                self.session.handle.expect("owned live packet session"),
                packet.as_ptr().cast(),
                count,
                &mut sent,
                (&self.buffers.address as *const packetAddress).cast(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if sent != count {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "Packet driver acknowledged an incomplete injection",
            ));
        }
        Ok(packetStep::reinjected { packetBytes: count })
    }
}

#[cfg(test)]
mod quotaChecks {
    use super::*;
    use crate::{
        control::{
            firewall::{endpointBlock, endpointQuota, quotaUsage},
            quotaLedger::quotaLedger,
            windowsPacket::openWindowsLedgerQuota,
        },
        system::socketProtocol,
    };
    use std::{
        net::UdpSocket,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
            mpsc,
        },
        thread,
        time::Duration,
    };
    struct pump {
        stop: Arc<AtomicBool>,
        worker: Option<thread::JoinHandle<io::Result<Vec<quotaUsage>>>>,
    }
    impl Drop for pump {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }
    #[test]
    #[ignore = "Captures outbound traffic: explicitly authorized isolated Windows VM with trusted installed driver only"]
    fn nativeLedgerQuotaProcessesLoopbackAndReleasesScope() {
        assert_eq!(
            std::env::var("unifinetDivertQuota").as_deref(),
            Ok("approved")
        );
        let dll = std::path::PathBuf::from(
            std::env::var_os("unifinetTrustedDivertDll").expect("explicit trusted WinDivert2 DLL"),
        );
        for (bind, packetBytes) in [("127.0.0.1:0", 128), ("[::1]:0", 148)] {
            let selected = UdpSocket::bind(bind).unwrap();
            let zero = UdpSocket::bind(bind).unwrap();
            let control = UdpSocket::bind(bind).unwrap();
            for receiver in [&selected, &zero, &control] {
                receiver
                    .set_read_timeout(Some(Duration::from_millis(250)))
                    .unwrap();
            }
            let rules =
                [selected.local_addr().unwrap(), zero.local_addr().unwrap()].map(|address| {
                    endpointQuota {
                        endpoint: endpointBlock {
                            address: address.ip(),
                            port: address.port(),
                            protocol: socketProtocol::udp,
                        },
                        budgetBytes: 1024,
                    }
                });
            let initial = quotaLedger::new([1; 16], 1, &rules).unwrap();
            let (_, lease) = initial.reserve(0, packetBytes).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let workerStop = stop.clone();
            let workerDll = dll.clone();
            let (ready, receiver) = mpsc::sync_channel(1);
            let worker = thread::spawn(move || -> io::Result<Vec<quotaUsage>> {
                let mut engine = match openWindowsLedgerQuota(&workerDll, &initial) {
                    Ok(engine) => engine,
                    Err(error) => {
                        let _ = ready.send(Err(error));
                        return Ok(Vec::new());
                    }
                };
                #[cfg(feature = "policyStore")]
                let installation = (|| -> io::Result<()> {
                    use crate::control::{
                        ledgerStorage::openLedgerFile,
                        quotaRecovery::{commitQuotaReservation, recoverQuotaLedger},
                    };
                    let committedDirectory = super::super::policyFile::checks::privateFixture();
                    let stagedDirectory = super::super::policyFile::checks::privateFixture();
                    let mut committed = openLedgerFile(&committedDirectory.0)?;
                    let mut staged = openLedgerFile(&stagedDirectory.0)?;
                    let key = [31; 32];
                    committed.replace(&initial, &key, b"committed")?;
                    let authority = std::cell::Cell::new(initial.revision());
                    let next = commitQuotaReservation(
                        &mut committed,
                        &mut staged,
                        initial.revision(),
                        &initial.epoch(),
                        0,
                        packetBytes,
                        &key,
                        b"committed",
                        b"staged",
                        |expected, next| {
                            assert_eq!(authority.get(), expected);
                            authority.set(next);
                            Ok(())
                        },
                        |committedLease| {
                            let saved = quotaLedger::openSealed(
                                &std::fs::read(committedDirectory.0.join("policy"))?,
                                &key,
                                b"committed",
                            )?;
                            assert_eq!(saved.revision(), authority.get());
                            assert_eq!(saved.rows()[0].reservedBytes(), packetBytes);
                            engine.installLease(committedLease)
                        },
                    )
                    .map_err(io::Error::other)?;
                    let recovered = recoverQuotaLedger(
                        &committed,
                        &staged,
                        authority.get(),
                        &initial.epoch(),
                        &key,
                        b"committed",
                        b"staged",
                    )?;
                    assert_eq!(recovered, next);
                    Ok(())
                })();
                #[cfg(not(feature = "policyStore"))]
                let installation = engine.installLease(&lease);
                if let Err(error) = installation {
                    let _ = ready.send(Err(error));
                    return Ok(Vec::new());
                }
                if ready.send(Ok(())).is_err() {
                    return Ok(Vec::new());
                }
                while !workerStop.load(Ordering::Acquire) {
                    engine.processNext(Duration::from_millis(10))?;
                }
                let usage = engine.usage()?;
                engine.quiesce()?;
                assert_eq!(
                    engine.usage().unwrap_err().kind(),
                    io::ErrorKind::NotConnected
                );
                assert_eq!(
                    engine.installLease(&lease).unwrap_err().kind(),
                    io::ErrorKind::PermissionDenied
                );
                engine.close()?;
                Ok(usage)
            });
            let mut guard = pump {
                stop,
                worker: Some(worker),
            };
            receiver
                .recv_timeout(Duration::from_secs(10))
                .unwrap()
                .unwrap();
            let sender = UdpSocket::bind(bind).unwrap();
            let mut data = [0; 256];
            sender
                .send_to(&[1; 100], selected.local_addr().unwrap())
                .unwrap();
            assert_eq!(selected.recv(&mut data).unwrap(), 100);
            sender
                .send_to(&[2; 100], selected.local_addr().unwrap())
                .unwrap();
            assert!(selected.recv(&mut data).is_err());
            sender
                .send_to(&[3; 100], zero.local_addr().unwrap())
                .unwrap();
            assert!(zero.recv(&mut data).is_err());
            sender
                .send_to(&[4; 100], control.local_addr().unwrap())
                .unwrap();
            assert_eq!(control.recv(&mut data).unwrap(), 100);
            guard.stop.store(true, Ordering::Release);
            let usage = guard.worker.take().unwrap().join().unwrap().unwrap();
            assert_eq!(usage[0].usedBytes, packetBytes);
            assert_eq!(usage[1].budgetBytes, 0);
            sender
                .send_to(&[5; 100], zero.local_addr().unwrap())
                .unwrap();
            assert_eq!(
                zero.recv(&mut data).unwrap(),
                100,
                "Closing the scope must restore future traffic"
            );
        }
    }
}
