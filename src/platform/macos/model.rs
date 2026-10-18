//! Numeric native DNS address translation; no CoreFoundation or OS calls here.
#![allow(non_snake_case)]
use std::{io, net::IpAddr};

pub(super) fn parseInterface(
    name: &str,
    lookup: impl Fn(&str) -> io::Result<u32>,
) -> io::Result<Option<u32>> {
    if name.is_empty() || name == "*" {
        return Ok(None);
    }
    let index = lookup(name)?;
    if index == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Unresolved configured DNS interface",
        ));
    }
    Ok(Some(index))
}
pub(super) fn parseAddress(
    text: &str,
    lookup: impl Fn(&str) -> io::Result<u32>,
) -> io::Result<(IpAddr, Option<u32>)> {
    if text.len() > 255 || text.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid configured DNS address",
        ));
    }
    let (host, zone) = match text.split_once('%') {
        Some((host, zone)) => (host, Some(zone)),
        None => (text, None),
    };
    let address: IpAddr = host
        .parse()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let scope = match zone {
        None => None,
        Some(zone) if zone.is_empty() || !address.is_ipv6() || zone.contains('%') => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid DNS address zone",
            ));
        }
        Some(zone) if zone.bytes().all(|value| value.is_ascii_digit()) => Some(
            zone.parse::<u32>()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?,
        ),
        Some(zone) => Some(lookup(zone)?),
    };
    Ok((address, scope))
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn numericAndNamedIpv6Zones() {
        let lookup = |name: &str| {
            if name == "en0" {
                Ok(7)
            } else {
                Err(io::Error::new(io::ErrorKind::NotFound, "Unknown interface"))
            }
        };
        assert_eq!(parseInterface("*", lookup).unwrap(), None);
        assert_eq!(parseInterface("", lookup).unwrap(), None);
        assert_eq!(parseInterface("en0", lookup).unwrap(), Some(7));
        assert!(parseInterface("en0", |_| Ok(0)).is_err());
        assert_eq!(
            parseAddress("192.0.2.53", lookup).unwrap(),
            ("192.0.2.53".parse().unwrap(), None)
        );
        assert_eq!(
            parseAddress("fe80::53%7", lookup).unwrap(),
            ("fe80::53".parse().unwrap(), Some(7))
        );
        assert_eq!(parseAddress("fe80::53%en0", lookup).unwrap().1, Some(7));
        assert_eq!(
            parseAddress("fe80::53%en9", lookup).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        for invalid in [
            "dns.example",
            "127.0.0.1%7",
            "fe80::53%",
            "fe80::53%7%8",
            "fe80::53%4294967296",
            "fe80::53\0",
        ] {
            assert_eq!(
                parseAddress(invalid, lookup).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }
}
