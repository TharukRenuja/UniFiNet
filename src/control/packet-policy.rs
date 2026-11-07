//! Bounded quota instructions, distinct from quota usage evidence. Authentication, revision
//! ordering, restart freshness and native enforcement remain the receiving host's responsibility.
#![allow(non_snake_case, non_camel_case_types)]
use super::firewall::{endpointBlock, endpointQuota, validateEndpointQuotas};
use crate::system::socketProtocol;
use std::{
    fmt, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

/// Validated process-local packet pacing limits; no delivery or physical-link guarantee.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct packetRate {
    rateBytesPerSecond: u64,
    maxPackets: usize,
    maxBytes: u64,
    maxDelay: Duration,
}
impl packetRate {
    /// Positive limits capped at 1 TiB/s, 4096 packets, 64 MiB and 60 seconds.
    pub fn new(
        rateBytesPerSecond: u64,
        maxPackets: usize,
        maxBytes: u64,
        maxDelay: Duration,
    ) -> io::Result<Self> {
        if rateBytesPerSecond == 0
            || rateBytesPerSecond > 1 << 40
            || maxPackets == 0
            || maxPackets > 4096
            || maxBytes == 0
            || maxBytes > 64 * 1024 * 1024
            || maxDelay.is_zero()
            || maxDelay > Duration::from_secs(60)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Pacing limits are outside supported bounds",
            ));
        }
        Ok(Self {
            rateBytesPerSecond,
            maxPackets,
            maxBytes,
            maxDelay,
        })
    }
    pub fn rateBytesPerSecond(&self) -> u64 {
        self.rateBytesPerSecond
    }
    pub fn maxPackets(&self) -> usize {
        self.maxPackets
    }
    pub fn maxBytes(&self) -> u64 {
        self.maxBytes
    }
    pub fn maxDelay(&self) -> Duration {
        self.maxDelay
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct packetQuotaUpdate {
    revision: u64,
    rules: Option<Vec<endpointQuota>>,
    pacing: Option<packetRate>,
}
impl fmt::Debug for packetQuotaUpdate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("packetQuotaUpdate")
            .field("revision", &self.revision)
            .field("ruleCount", &self.rules.as_ref().map(Vec::len))
            .field("paced", &self.pacing.is_some())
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
            pacing: None,
        })
    }
    /// Publishes quotas with a bounded packet queue. Duplicate delivery must preserve both
    /// allowance and queued ownership; the receiving host controls lifecycle and authorization.
    pub fn publishPaced(
        revision: u64,
        rules: &[endpointQuota],
        rate: packetRate,
    ) -> io::Result<Self> {
        let mut update = Self::publish(revision, rules)?;
        update.pacing = Some(rate);
        Ok(update)
    }
    pub fn pacing(&self) -> Option<&packetRate> {
        self.pacing.as_ref()
    }
    pub fn revoke(revision: u64) -> io::Result<Self> {
        if revision == 0 {
            return Err(invalidInput());
        }
        Ok(Self {
            revision,
            rules: None,
            pacing: None,
        })
    }
    pub fn revision(&self) -> u64 {
        self.revision
    }
    /// None denotes revocation; Some(empty) is an explicit empty publication.
    pub fn rules(&self) -> Option<&[endpointQuota]> {
        self.rules.as_deref()
    }
    /// Sensitive unauthenticated UNFP instructions: v1 is 20..=7188 bytes; paced v2
    /// is 52..=7220 bytes. Contains no usage,
    /// continuity, scope or authorization proof. Replaying publication must not reset allowance.
    pub fn encode(&self) -> Vec<u8> {
        let count = self.rules.as_ref().map_or(0, Vec::len);
        let header = if self.pacing.is_some() { 52 } else { 20 };
        let mut bytes = Vec::with_capacity(header + count * 28);
        bytes.extend_from_slice(b"UNFP");
        bytes.extend_from_slice(&[
            if self.pacing.is_some() { 2 } else { 1 },
            if self.pacing.is_some() {
                2
            } else {
                u8::from(self.rules.is_none())
            },
            0,
            0,
        ]);
        bytes.extend_from_slice(&(count as u16).to_be_bytes());
        bytes.extend_from_slice(&[0; 2]);
        bytes.extend_from_slice(&self.revision.to_be_bytes());
        if let Some(rate) = &self.pacing {
            bytes.extend_from_slice(&rate.rateBytesPerSecond.to_be_bytes());
            bytes.extend_from_slice(&(rate.maxPackets as u64).to_be_bytes());
            bytes.extend_from_slice(&rate.maxBytes.to_be_bytes());
            bytes.extend_from_slice(&(rate.maxDelay.as_nanos() as u64).to_be_bytes());
        }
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
        if !(20..=7220).contains(&bytes.len()) || &bytes[..4] != b"UNFP" {
            return Err(invalid());
        }
        if ![1, 2].contains(&bytes[4]) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Unsupported packet quota instruction version",
            ));
        }
        if bytes[6..8] != [0; 2] || bytes[10..12] != [0; 2] {
            return Err(invalid());
        }
        let count = usize::from(u16::from_be_bytes(bytes[8..10].try_into().unwrap()));
        let header = if bytes[4] == 2 { 52 } else { 20 };
        if count > 256 || bytes.len() != header + count * 28 {
            return Err(invalid());
        }
        let revision = u64::from_be_bytes(bytes[12..20].try_into().unwrap());
        let pacing = if bytes[4] == 2 {
            if bytes[5] != 2 {
                return Err(invalid());
            }
            Some(
                packetRate::new(
                    u64::from_be_bytes(bytes[20..28].try_into().unwrap()),
                    usize::try_from(u64::from_be_bytes(bytes[28..36].try_into().unwrap()))
                        .map_err(|_| invalid())?,
                    u64::from_be_bytes(bytes[36..44].try_into().unwrap()),
                    Duration::from_nanos(u64::from_be_bytes(bytes[44..52].try_into().unwrap())),
                )
                .map_err(|_| invalid())?,
            )
        } else {
            match bytes[5] {
                1 if count == 0 => return Self::revoke(revision).map_err(|_| invalid()),
                0 => {}
                _ => return Err(invalid()),
            }
            None
        };
        let mut rules = Vec::with_capacity(count);
        for row in bytes[header..].as_chunks::<28>().0 {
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
        match pacing {
            Some(rate) => Self::publishPaced(revision, &rules, rate),
            None => Self::publish(revision, &rules),
        }
        .map_err(|_| invalid())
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
