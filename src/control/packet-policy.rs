//! Bounded quota instructions, distinct from quota usage evidence. Authentication, revision
//! ordering, restart freshness and native enforcement remain the receiving host's responsibility.
#![allow(non_snake_case, non_camel_case_types)]
use super::firewall::{endpointBlock, endpointQuota, validateEndpointQuotas};
use crate::system::socketProtocol;
use std::{
    fmt, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

#[derive(Clone, PartialEq, Eq)]
pub struct packetQuotaUpdate {
    revision: u64,
    rules: Option<Vec<endpointQuota>>,
}
impl fmt::Debug for packetQuotaUpdate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("packetQuotaUpdate")
            .field("revision", &self.revision)
            .field("ruleCount", &self.rules.as_ref().map(Vec::len))
            .finish()
    }
}
impl packetQuotaUpdate {
    /// Validates and copies at most256 distinct endpoint budgets. Empty publication is active
    /// with no selected quotas; revocation instead makes packet enforcement unavailable.
    pub fn publish(revision: u64, rules: &[endpointQuota]) -> io::Result<Self> {
        if revision == 0 {
            return Err(invalidInput());
        }
        validateEndpointQuotas(rules)?;
        Ok(Self {
            revision,
            rules: Some(rules.to_vec()),
        })
    }
    pub fn revoke(revision: u64) -> io::Result<Self> {
        if revision == 0 {
            return Err(invalidInput());
        }
        Ok(Self {
            revision,
            rules: None,
        })
    }
    pub fn revision(&self) -> u64 {
        self.revision
    }
    /// None denotes revocation; Some(empty) is an explicit empty publication.
    pub fn rules(&self) -> Option<&[endpointQuota]> {
        self.rules.as_deref()
    }
    /// Sensitive unauthenticated UNFP v1 instructions,20..=7188 bytes. Contains no usage,
    /// continuity, scope or authorization proof. Replaying publication must not reset allowance.
    pub fn encode(&self) -> Vec<u8> {
        let count = self.rules.as_ref().map_or(0, Vec::len);
        let mut bytes = Vec::with_capacity(20 + count * 28);
        bytes.extend_from_slice(b"UNFP");
        bytes.extend_from_slice(&[1, u8::from(self.rules.is_none()), 0, 0]);
        bytes.extend_from_slice(&(count as u16).to_be_bytes());
        bytes.extend_from_slice(&[0; 2]);
        bytes.extend_from_slice(&self.revision.to_be_bytes());
        for rule in self.rules.iter().flatten() {
            bytes.push(if rule.endpoint.address.is_ipv4() {
                4
            } else {
                6
            });
            bytes.push(match rule.endpoint.protocol {
                socketProtocol::tcp => 6,
                socketProtocol::udp => 17,
            });
            bytes.extend_from_slice(&rule.endpoint.port.to_be_bytes());
            match rule.endpoint.address {
                IpAddr::V4(address) => {
                    bytes.extend_from_slice(&address.octets());
                    bytes.extend_from_slice(&[0; 12]);
                }
                IpAddr::V6(address) => bytes.extend_from_slice(&address.octets()),
            }
            bytes.extend_from_slice(&rule.budgetBytes.to_be_bytes());
        }
        bytes
    }
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if !(20..=7188).contains(&bytes.len()) || &bytes[..4] != b"UNFP" {
            return Err(invalid());
        }
        if bytes[4] != 1 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Unsupported packet quota instruction version",
            ));
        }
        if bytes[6..8] != [0; 2] || bytes[10..12] != [0; 2] {
            return Err(invalid());
        }
        let count = usize::from(u16::from_be_bytes(bytes[8..10].try_into().unwrap()));
        if count > 256 || bytes.len() != 20 + count * 28 {
            return Err(invalid());
        }
        let revision = u64::from_be_bytes(bytes[12..20].try_into().unwrap());
        match bytes[5] {
            1 if count == 0 => return Self::revoke(revision).map_err(|_| invalid()),
            0 => {}
            _ => return Err(invalid()),
        }
        let mut rules = Vec::with_capacity(count);
        for row in bytes[20..].chunks_exact(28) {
            let address = match row[0] {
                4 if row[8..20] == [0; 12] => {
                    IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&row[4..8]).unwrap()))
                }
                6 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&row[4..20]).unwrap())),
                _ => return Err(invalid()),
            };
            let protocol = match row[1] {
                6 => socketProtocol::tcp,
                17 => socketProtocol::udp,
                _ => return Err(invalid()),
            };
            rules.push(endpointQuota {
                endpoint: endpointBlock {
                    address,
                    protocol,
                    port: u16::from_be_bytes(row[2..4].try_into().unwrap()),
                },
                budgetBytes: u64::from_be_bytes(row[20..28].try_into().unwrap()),
            });
        }
        Self::publish(revision, &rules).map_err(|_| invalid())
    }
}
fn invalidInput() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "Packet quota instructions require a nonzero revision",
    )
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid bounded packet quota instructions",
    )
}
