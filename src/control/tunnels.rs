//! Explicitly owned packet devices. Creation does not configure routing or encryption.
#![allow(non_camel_case_types, non_snake_case)]
use std::io;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum packetLayer {
    ip,
    ethernet,
}

/// One complete packet; Debug deliberately excludes its contents.
pub struct tunnelPacket {
    pub protocol: u16,
    pub bytes: Vec<u8>,
}
impl std::fmt::Debug for tunnelPacket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("tunnelPacket")
            .field("protocol", &self.protocol)
            .field("length", &self.bytes.len())
            .finish()
    }
}

/// An owned packet device. Dropping it releases its queue and provider-owned resources.
/// No raw descriptor or clone is exported. External privileged actors can still alter it.
pub struct packetDevice {
    #[cfg(target_os = "linux")]
    native: crate::platform::linux::tunnels::device,
    #[cfg(target_os = "macos")]
    native: crate::platform::macos::tunnels::device,
    #[cfg(windows)]
    native: crate::platform::windows::tunnels::device,
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    never: std::convert::Infallible,
}
impl packetDevice {
    /// Nonblocking: WouldBlock means no packet. A truncation error consumes that packet.
    /// maxBytes must be 1..=1MiB. No payload is logged by this library.
    pub fn tryReceive(&mut self, maxBytes: usize) -> io::Result<tunnelPacket> {
        if !(1..=1048576).contains(&maxBytes) {
            return Err(invalid("Invalid packet bound"));
        }
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            self.native.receive(maxBytes)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            match self.never {}
        }
    }
    /// Inject one packet into the kernel; success is not remote delivery.
    /// protocol is an Ethernet EtherType (IPv4=0x0800, IPv6=0x86dd).
    /// WouldBlock is safe to retry; never retry a partial-write error blindly.
    pub fn trySend(&mut self, protocol: u16, bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() || bytes.len() > 1048576 {
            return Err(invalid("Invalid packet bound"));
        }
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            self.native.send(protocol, bytes)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = protocol;
            match self.never {}
        }
    }
}
/// Requires native privilege. Refuses an existing name; never auto-elevates.
/// Linux accepts explicit TUN/TAP names; macOS accepts IP-only utunN names.
/// macOS callers must synchronize concurrent process exec with creation (fcntl CLOEXEC window).
pub fn createPacketDevice(name: &str, layer: packetLayer) -> io::Result<packetDevice> {
    validateName(name)?;
    #[cfg(target_os = "linux")]
    {
        Ok(packetDevice {
            native: crate::platform::linux::tunnels::create(name, layer)?,
        })
    }
    #[cfg(target_os = "macos")]
    {
        Ok(packetDevice {
            native: crate::platform::macos::tunnels::create(name, layer)?,
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = layer;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Packet device provider unavailable",
        ))
    }
}
fn validateName(name: &str) -> io::Result<()> {
    if name.is_empty()
        || name.len() > 15
        || name == "."
        || name == ".."
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err(invalid("Invalid explicit device name"));
    }
    Ok(())
}
pub(crate) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn namesAndPrivacy() {
        for name in [
            "",
            ".",
            "..",
            "tun%d",
            "a/b",
            "a b",
            "a\0b",
            "1234567890123456",
        ] {
            assert!(validateName(name).is_err());
        }
        for name in ["tun0", "test-device", "a.1"] {
            validateName(name).unwrap();
        }
        let packet = tunnelPacket {
            protocol: 0x800,
            bytes: b"private-secret".to_vec(),
        };
        assert!(!format!("{packet:?}").contains("private-secret"));
    }
}

/// Create a Wintun adapter and packet session using an explicit trusted DLL.
/// DLL loading can clean legacy devices; creation may install/update a driver
/// and rename an existing adapter on name conflict.
/// Unlike createPacketDevice, this is NOT an exclusive-name operation.
/// Closing asks Wintun to remove the adapter; removal failure is not reported by its void API.
/// It does not uninstall the driver or undo renames.
/// Native calls can block; no elevation, download or global logger is performed here.
/// # Safety
/// The DLL and its dependencies must be trusted executable code implementing the Wintun ABI.
/// Caller must protect their installation paths against replacement and authorize driver/name effects.
#[cfg(windows)]
pub unsafe fn createWintunPacketDevice(
    dllPath: &std::path::Path,
    name: &str,
    ringCapacity: u32,
) -> io::Result<packetDevice> {
    validateName(name)?;
    Ok(packetDevice {
        native: unsafe { crate::platform::windows::tunnels::create(dllPath, name, ringCapacity) }?,
    })
}
