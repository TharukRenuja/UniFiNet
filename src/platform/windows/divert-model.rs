//! WinDivert NETWORK metadata interpretation; no packet contents are retained.
#![allow(non_snake_case)]
pub(super) fn supportsOutbound(address: &[u8], packet: &[u8]) -> bool {
    if address.len() != 80 {
        return false;
    }
    let flags = u32::from_le_bytes(address[8..12].try_into().unwrap());
    let family = packet.first().map(|byte| byte >> 4);
    flags & 0xffff == 0
        && flags & (1 << 17) != 0
        && flags & ((1 << 16) | (1 << 19)) == 0
        && matches!(family, Some(4 | 6))
        && (flags & (1 << 20) != 0) == (family == Some(6))
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn onlyConcreteNonSniffedNonImpostorOutboundPacketsPass() {
        let mut address = [0u8; 80];
        let packet = [0x45u8; 20];
        for flags in [1u32 << 17, (1 << 17) | (1 << 18), (1 << 17) | (7 << 21)] {
            address[8..12].copy_from_slice(&flags.to_le_bytes());
            assert!(supportsOutbound(&address, &packet));
        }
        for flags in [
            0u32,
            1,
            (1 << 17) | 1,
            (1 << 17) | (1 << 8),
            (1 << 17) | (1 << 16),
            (1 << 17) | (1 << 19),
            (1 << 17) | (1 << 20),
        ] {
            address[8..12].copy_from_slice(&flags.to_le_bytes());
            assert!(!supportsOutbound(&address, &packet));
        }
        address[8..12].copy_from_slice(&((1u32 << 17) | (1 << 20)).to_le_bytes());
        assert!(supportsOutbound(&address, &[0x60]));
        assert!(!supportsOutbound(&address[..79], &[0x60]));
        assert!(!supportsOutbound(&address, &[]));
    }
}
