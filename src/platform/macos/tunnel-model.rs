#![allow(non_snake_case)]
use crate::control::tunnels::{invalid, tunnelPacket};
use std::io;
pub(super) fn unit(name: &str) -> io::Result<u32> {
    let suffix = name
        .strip_prefix("utun")
        .ok_or_else(|| invalid("macOS requires utunN name"))?;
    let index = suffix
        .parse::<u32>()
        .map_err(|_| invalid("Invalid utun index"))?;
    if suffix != index.to_string() || index > i32::MAX as u32 - 1 {
        return Err(invalid("Invalid utun index"));
    }
    Ok(index + 1)
}
pub(super) fn family(protocol: u16) -> io::Result<u32> {
    match protocol {
        0x0800 => Ok(2),
        0x86dd => Ok(30),
        _ => Err(invalid("utun requires IPv4 or IPv6")),
    }
}
pub(super) fn decode(
    mut bytes: Vec<u8>,
    count: usize,
    truncated: bool,
) -> io::Result<tunnelPacket> {
    if truncated || count <= 4 || count > bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Incomplete utun packet consumed",
        ));
    }
    let family = u32::from_be_bytes(bytes[..4].try_into().unwrap());
    let protocol = match family {
        2 => 0x0800,
        30 => 0x86dd,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Unknown utun packet family",
            ));
        }
    };
    bytes.truncate(count);
    bytes.drain(..4);
    Ok(tunnelPacket { protocol, bytes })
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn explicitUnit() {
        assert_eq!(unit("utun0").unwrap(), 1);
        assert_eq!(unit("utun42").unwrap(), 43);
        for name in [
            "tun0",
            "utun",
            "utun01",
            "utun+1",
            "utun2147483647",
            "utun4294967295",
        ] {
            assert!(unit(name).is_err());
        }
    }
    #[test]
    fn framing() {
        for protocol in [0x0800, 0x86dd] {
            let mut bytes = family(protocol).unwrap().to_be_bytes().to_vec();
            bytes.push(7);
            assert_eq!(decode(bytes.clone(), 5, false).unwrap().protocol, protocol);
            assert!(decode(bytes, 5, true).is_err());
        }
        assert!(family(1).is_err());
        assert!(decode(vec![0; 4], 4, false).is_err());
        assert!(decode(vec![0; 5], 5, false).is_err());
    }
}
