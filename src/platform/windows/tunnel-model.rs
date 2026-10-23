#![allow(non_snake_case)]
use crate::control::tunnels::invalid;
use std::io;
pub(super) fn validateCapacity(capacity: u32) -> io::Result<()> {
    if !(0x20000..=0x4000000).contains(&capacity) || !capacity.is_power_of_two() {
        return Err(invalid("Invalid Wintun ring capacity"));
    }
    Ok(())
}
pub(super) fn protocol(bytes: &[u8]) -> io::Result<u16> {
    match bytes.first().map(|b| b >> 4) {
        Some(4) => Ok(0x0800),
        Some(6) => Ok(0x86dd),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Unknown IP packet version",
        )),
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn ringBounds() {
        for n in [0x20000, 0x4000000] {
            validateCapacity(n).unwrap();
        }
        for n in [0, 1, 0x1ffff, 0x20001, 0x8000000] {
            assert!(validateCapacity(n).is_err());
        }
    }
    #[test]
    fn packetVersion() {
        assert_eq!(protocol(&[0x45]).unwrap(), 0x800);
        assert_eq!(protocol(&[0x60]).unwrap(), 0x86dd);
        assert!(protocol(&[]).is_err());
        assert!(protocol(&[0]).is_err());
    }
}
