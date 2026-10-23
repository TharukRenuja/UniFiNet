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

/// An exclusive nonpersistent device. Dropping it closes its owned queue.
/// No raw descriptor or clone is exported. External privileged actors can still alter it.
pub struct packetDevice {
    #[cfg(target_os = "linux")]
    native: crate::platform::linux::tunnels::device,
    #[cfg(not(target_os = "linux"))]
    never: std::convert::Infallible,
}
impl packetDevice {
    /// Nonblocking: WouldBlock means no packet. A truncation error consumes that packet.
    /// maxBytes must be 1..=1MiB. No payload is logged by this library.
    pub fn tryReceive(&mut self, maxBytes: usize) -> io::Result<tunnelPacket> {
        if !(1..=1048576).contains(&maxBytes) {
            return Err(invalid("Invalid packet bound"));
        }
        #[cfg(target_os = "linux")]
        {
            self.native.receive(maxBytes)
        }
        #[cfg(not(target_os = "linux"))]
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
        #[cfg(target_os = "linux")]
        {
            self.native.send(protocol, bytes)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = protocol;
            match self.never {}
        }
    }
}
/// Requires native privilege. Refuses an existing name; never auto-elevates.
/// Linux only currently. Interface remains administratively down until explicitly configured.
pub fn createPacketDevice(name: &str, layer: packetLayer) -> io::Result<packetDevice> {
    validateName(name)?;
    #[cfg(target_os = "linux")]
    {
        Ok(packetDevice {
            native: crate::platform::linux::tunnels::create(name, layer)?,
        })
    }
    #[cfg(not(target_os = "linux"))]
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
