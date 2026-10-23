#![allow(non_camel_case_types, non_snake_case)]
use super::tunnelModel;
use crate::control::tunnels::{invalid, tunnelPacket};
use std::{
    ffi::{CStr, c_void},
    io,
    os::windows::ffi::OsStrExt,
    path::Path,
    ptr,
};
use windows_sys::{
    Win32::{
        Foundation::{FreeLibrary, HMODULE},
        System::LibraryLoader::{
            GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
            LoadLibraryExW,
        },
    },
    core::GUID,
};
type handle = *mut c_void;
struct library(HMODULE);
impl Drop for library {
    fn drop(&mut self) {
        unsafe {
            FreeLibrary(self.0);
        }
    }
}
struct api {
    create: unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> handle,
    close: unsafe extern "system" fn(handle),
    start: unsafe extern "system" fn(handle, u32) -> handle,
    end: unsafe extern "system" fn(handle),
    readEvent: unsafe extern "system" fn(handle) -> handle,
    receive: unsafe extern "system" fn(handle, *mut u32) -> *mut u8,
    release: unsafe extern "system" fn(handle, *const u8),
    allocate: unsafe extern "system" fn(handle, u32) -> *mut u8,
    send: unsafe extern "system" fn(handle, *const u8),
    // Ownership keeps all resolved code loaded until handles are released.
    #[allow(dead_code)]
    library: library,
}
impl api {
    unsafe fn load(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(invalid("Wintun requires an absolute trusted DLL path"));
        }
        let mut path = path.as_os_str().encode_wide().collect::<Vec<_>>();
        if path.is_empty() || path.len() > 32766 || path.contains(&0) {
            return Err(invalid("Invalid DLL path"));
        }
        path.push(0);
        let module = unsafe {
            LoadLibraryExW(
                path.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }
        let moduleGuard = library(module);
        macro_rules! resolve {
            ($name:literal,$ty:ty) => {{
                let symbol = unsafe {
                    GetProcAddress(
                        module,
                        CStr::from_bytes_with_nul($name).unwrap().as_ptr().cast(),
                    )
                }
                .ok_or_else(io::Error::last_os_error)?;
                unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(symbol) }
            }};
        }
        Ok(Self {
            create: resolve!(
                b"WintunCreateAdapter\0",
                unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> handle
            ),
            close: resolve!(b"WintunCloseAdapter\0", unsafe extern "system" fn(handle)),
            start: resolve!(
                b"WintunStartSession\0",
                unsafe extern "system" fn(handle, u32) -> handle
            ),
            end: resolve!(b"WintunEndSession\0", unsafe extern "system" fn(handle)),
            readEvent: resolve!(
                b"WintunGetReadWaitEvent\0",
                unsafe extern "system" fn(handle) -> handle
            ),
            receive: resolve!(
                b"WintunReceivePacket\0",
                unsafe extern "system" fn(handle, *mut u32) -> *mut u8
            ),
            release: resolve!(
                b"WintunReleaseReceivePacket\0",
                unsafe extern "system" fn(handle, *const u8)
            ),
            allocate: resolve!(
                b"WintunAllocateSendPacket\0",
                unsafe extern "system" fn(handle, u32) -> *mut u8
            ),
            send: resolve!(
                b"WintunSendPacket\0",
                unsafe extern "system" fn(handle, *const u8)
            ),
            library: moduleGuard,
        })
    }
}
pub(crate) struct device {
    api: api,
    adapter: handle,
    session: handle,
}
impl Drop for device {
    fn drop(&mut self) {
        unsafe {
            (self.api.end)(self.session);
            (self.api.close)(self.adapter);
        }
    }
}
pub(crate) unsafe fn create(path: &Path, name: &str, capacity: u32) -> io::Result<device> {
    tunnelModel::validateCapacity(capacity)?;
    let api = unsafe { api::load(path) }?;
    let name = name.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    let kind = "unifinet".encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    let adapter = unsafe { (api.create)(name.as_ptr(), kind.as_ptr(), ptr::null()) };
    if adapter.is_null() {
        return Err(io::Error::last_os_error());
    }
    let session = unsafe { (api.start)(adapter, capacity) };
    if session.is_null() {
        let error = io::Error::last_os_error();
        unsafe {
            (api.close)(adapter);
        }
        return Err(error);
    }
    Ok(device {
        api,
        adapter,
        session,
    })
}
struct received<'a> {
    owner: &'a device,
    pointer: *mut u8,
}
impl Drop for received<'_> {
    fn drop(&mut self) {
        unsafe {
            (self.owner.api.release)(self.owner.session, self.pointer);
        }
    }
}
fn nativeError(wouldBlock: i32) -> io::Error {
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(wouldBlock) {
        io::Error::new(io::ErrorKind::WouldBlock, error)
    } else {
        error
    }
}
impl device {
    pub(crate) fn waitReadable(&mut self, millis: u32) -> io::Result<bool> {
        use windows_sys::Win32::{
            Foundation::{WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT},
            System::Threading::WaitForSingleObject,
        };
        let event = unsafe { (self.api.readEvent)(self.session) };
        if event.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Missing session-owned packet event",
            ));
        }
        // Borrowed session event: never CloseHandle it.
        match unsafe { WaitForSingleObject(event, millis) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            WAIT_FAILED => Err(io::Error::last_os_error()),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Unexpected packet wait result",
            )),
        }
    }

    pub(crate) fn receive(&mut self, maxBytes: usize) -> io::Result<tunnelPacket> {
        let mut length = 0;
        let pointer = unsafe { (self.api.receive)(self.session, &mut length) };
        if pointer.is_null() {
            return Err(nativeError(259));
        }
        let packet = received {
            owner: self,
            pointer,
        };
        if length == 0 || length > 65535 || length as usize > maxBytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Oversized or invalid Wintun packet consumed",
            ));
        }
        let bytes = unsafe { std::slice::from_raw_parts(packet.pointer, length as usize) };
        let protocol = tunnelModel::protocol(bytes)?;
        Ok(tunnelPacket {
            protocol,
            bytes: bytes.to_vec(),
        })
    }
    pub(crate) fn send(&mut self, protocol: u16, bytes: &[u8]) -> io::Result<()> {
        if bytes.len() > 65535 || tunnelModel::protocol(bytes)? != protocol {
            return Err(invalid("Invalid Wintun packet protocol or length"));
        }
        let pointer = unsafe { (self.api.allocate)(self.session, bytes.len() as u32) };
        if pointer.is_null() {
            return Err(nativeError(111));
        }
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), pointer, bytes.len());
            (self.api.send)(self.session, pointer);
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(non_upper_case_globals)]
mod checks {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    static order: AtomicU32 = AtomicU32::new(0);
    static releases: AtomicU32 = AtomicU32::new(0);
    unsafe extern "system" fn createFake(_: *const u16, _: *const u16, _: *const GUID) -> handle {
        ptr::dangling_mut::<u8>().cast()
    }
    unsafe extern "system" fn closeFake(_: handle) {
        assert_eq!(order.swap(2, Ordering::SeqCst), 1);
    }
    unsafe extern "system" fn startFake(_: handle, _: u32) -> handle {
        ptr::dangling_mut::<u8>().cast()
    }
    unsafe extern "system" fn endFake(_: handle) {
        assert_eq!(order.swap(1, Ordering::SeqCst), 0);
    }
    unsafe extern "system" fn startEventFake(_: handle) -> handle {
        ptr::null_mut()
    }
    static packet: [u8; 2] = [0x45, 0];
    unsafe extern "system" fn receiveFake(_: handle, length: *mut u32) -> *mut u8 {
        unsafe { *length = 2 };
        packet.as_ptr().cast_mut()
    }
    unsafe extern "system" fn releaseFake(_: handle, _: *const u8) {
        releases.fetch_add(1, Ordering::SeqCst);
    }
    unsafe extern "system" fn allocateFake(_: handle, _: u32) -> *mut u8 {
        ptr::null_mut()
    }
    unsafe extern "system" fn sendFake(_: handle, _: *const u8) {}
    #[test]
    fn ownedTeardownAndRelease() {
        let module = unsafe {
            LoadLibraryExW(
                windows_sys::w!("kernel32.dll"),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        assert!(!module.is_null());
        let api = api {
            create: createFake,
            close: closeFake,
            start: startFake,
            end: endFake,
            readEvent: startEventFake,
            receive: receiveFake,
            release: releaseFake,
            allocate: allocateFake,
            send: sendFake,
            library: library(module),
        };
        order.store(0, Ordering::SeqCst);
        releases.store(0, Ordering::SeqCst);
        let mut device = device {
            api,
            adapter: ptr::dangling_mut::<u8>().cast(),
            session: ptr::dangling_mut::<u8>().cast(),
        };
        assert_eq!(
            device.waitReadable(1).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(device.receive(1).is_err());
        assert_eq!(releases.load(Ordering::SeqCst), 1);
        let row = device.receive(2).unwrap();
        assert_eq!(row.protocol, 0x800);
        assert_eq!(row.bytes, [0x45, 0]);
        assert_eq!(releases.load(Ordering::SeqCst), 2);
        drop(device);
        assert_eq!(order.load(Ordering::SeqCst), 2);
    }
}
