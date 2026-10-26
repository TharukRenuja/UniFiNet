//! Bounded portable policy records; bytes are sensitive and unauthenticated.
#![allow(non_snake_case)]
use super::flowPolicy;
use crate::control::firewall::subnetBlock;
use crate::system::socketProtocol;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
impl flowPolicy {
    /// Versioned binary snapshot, at most5648 bytes. No encryption, authentication or I/O.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(16 + self.rules.len() * 22);
        bytes.extend_from_slice(b"UNFR");
        bytes.extend_from_slice(&[1, 0]);
        bytes.extend_from_slice(&(self.rules.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&self.revision.to_be_bytes());
        encodeRules(&mut bytes, &self.rules);
        bytes
    }
    /// Strict bounded decoding; never installs or authenticates policy. Unknown versions fail.
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if !(16..=5648).contains(&bytes.len()) || &bytes[..4] != b"UNFR" || bytes[5] != 0 {
            return Err(invalid());
        }
        if bytes[4] != 1 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Unsupported flow policy record version",
            ));
        }
        let count = usize::from(u16::from_be_bytes(bytes[6..8].try_into().unwrap()));
        if count > 256 || bytes.len() != 16 + count * 22 {
            return Err(invalid());
        }
        let revision = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
        let rules = decodeRules(&bytes[16..])?;
        Self::new(revision, &rules).map_err(|_| invalid())
    }
}
pub(super) fn encodeRules(bytes: &mut Vec<u8>, rules: &[subnetBlock]) {
    for rule in rules {
        bytes.extend_from_slice(&[
            if rule.network.is_ipv4() { 4 } else { 6 },
            rule.prefixLength,
            match rule.protocol {
                socketProtocol::tcp => 6,
                socketProtocol::udp => 17,
            },
            0,
        ]);
        bytes.extend_from_slice(&rule.port.to_be_bytes());
        match rule.network {
            IpAddr::V4(address) => {
                bytes.extend_from_slice(&address.octets());
                bytes.extend_from_slice(&[0; 12]);
            }
            IpAddr::V6(address) => bytes.extend_from_slice(&address.octets()),
        }
    }
}
pub(super) fn decodeRules(bytes: &[u8]) -> io::Result<Vec<subnetBlock>> {
    if bytes.len() > 256 * 22 || bytes.len() % 22 != 0 {
        return Err(invalid());
    }
    let mut rules = Vec::with_capacity(bytes.len() / 22);
    for row in bytes.chunks_exact(22) {
        if row[3] != 0 {
            return Err(invalid());
        }
        let network = match row[0] {
            4 if row[10..].iter().all(|value| *value == 0) => {
                IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&row[6..10]).unwrap()))
            }
            6 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&row[6..22]).unwrap())),
            _ => return Err(invalid()),
        };
        let protocol = match row[2] {
            6 => socketProtocol::tcp,
            17 => socketProtocol::udp,
            _ => return Err(invalid()),
        };
        rules.push(subnetBlock {
            network,
            prefixLength: row[1],
            port: u16::from_be_bytes(row[4..6].try_into().unwrap()),
            protocol,
        });
    }
    Ok(rules)
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid bounded flow policy record",
    )
}
