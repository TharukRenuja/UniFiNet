//! Bounded quota evidence in the existing endpointQuota native packet-length-byte basis,
//! never application payload bytes. The host supplies matching scope/measurement epoch and
//! an independently trusted revision. No platform, source or session identity is inferred;
//! a shared format does not establish universal native accounting parity or durable quotas.
#![allow(non_snake_case, non_camel_case_types)]
use super::firewall::{endpointBlock, endpointQuota, quotaUsage, validateEndpointQuotas};
use crate::system::socketProtocol;
use std::{
    fmt, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

/// Caller assertion about measurement continuity, not independently verified native evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum quotaContinuity {
    continuous,
    gap,
}

#[derive(Clone, PartialEq, Eq)]
pub struct quotaCheckpoint {
    revision: u64,
    rows: Vec<quotaUsage>,
    continuity: quotaContinuity,
}
impl fmt::Debug for quotaCheckpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("quotaCheckpoint")
            .field("revision", &self.revision)
            .field("rowCount", &self.rows.len())
            .field("continuity", &self.continuity)
            .finish()
    }
}
impl quotaCheckpoint {
    /// Validate a nonzero revision and at most256 distinct endpoint selectors/budgets.
    /// Native usage may exceed the budget; every u64 usage value is retained without clamping.
    /// Rows must share the host-established scope/epoch and native packet-length-byte basis;
    /// construction cannot verify these assertions or continuity against a native source.
    pub fn new(
        revision: u64,
        rows: &[quotaUsage],
        continuity: quotaContinuity,
    ) -> io::Result<Self> {
        if revision == 0 || rows.len() > 256 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid quota checkpoint revision or row count",
            ));
        }
        let rules = rows
            .iter()
            .map(|row| endpointQuota {
                endpoint: row.endpoint.clone(),
                budgetBytes: row.budgetBytes,
            })
            .collect::<Vec<_>>();
        validateEndpointQuotas(&rules)?;
        Ok(Self {
            revision,
            rows: rows.to_vec(),
            continuity,
        })
    }
    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn rows(&self) -> &[quotaUsage] {
        &self.rows
    }
    pub fn continuity(&self) -> quotaContinuity {
        self.continuity
    }

    /// Unknown through a gap. This arithmetic does not install or restore a native budget.
    pub fn remainingAllowance(&self, index: usize) -> io::Result<Option<u64>> {
        let row = self.rows.get(index).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "Quota row index out of range")
        })?;
        Ok(match self.continuity {
            quotaContinuity::continuous => Some(row.budgetBytes.saturating_sub(row.usedBytes)),
            quotaContinuity::gap => None,
        })
    }

    /// Sensitive, unauthenticated binary evidence,20..=9236 bytes. The host must protect
    /// persistence and independently trust its revision before use. No encryption or I/O.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(20 + self.rows.len() * 36);
        bytes.extend_from_slice(b"UNFQ");
        bytes.push(1);
        bytes.push(match self.continuity {
            quotaContinuity::continuous => 0,
            quotaContinuity::gap => 1,
        });
        bytes.extend_from_slice(&[0; 2]);
        bytes.extend_from_slice(&(self.rows.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&[0; 2]);
        bytes.extend_from_slice(&self.revision.to_be_bytes());
        for row in &self.rows {
            bytes.push(if row.endpoint.address.is_ipv4() { 4 } else { 6 });
            bytes.push(match row.endpoint.protocol {
                socketProtocol::tcp => 6,
                socketProtocol::udp => 17,
            });
            bytes.extend_from_slice(&row.endpoint.port.to_be_bytes());
            match row.endpoint.address {
                IpAddr::V4(address) => {
                    bytes.extend_from_slice(&address.octets());
                    bytes.extend_from_slice(&[0; 12]);
                }
                IpAddr::V6(address) => bytes.extend_from_slice(&address.octets()),
            }
            bytes.extend_from_slice(&row.budgetBytes.to_be_bytes());
            bytes.extend_from_slice(&row.usedBytes.to_be_bytes());
        }
        bytes
    }

    /// Strict bounded decoding. Continuity and revision are caller-provided assertions;
    /// successful decoding authenticates neither and never changes native enforcement.
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if !(20..=9236).contains(&bytes.len()) || &bytes[..4] != b"UNFQ" {
            return Err(invalid());
        }
        if bytes[4] != 1 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Unsupported quota record version",
            ));
        }
        if bytes[6..8] != [0; 2] || bytes[10..12] != [0; 2] {
            return Err(invalid());
        }
        let continuity = match bytes[5] {
            0 => quotaContinuity::continuous,
            1 => quotaContinuity::gap,
            _ => return Err(invalid()),
        };
        let count = usize::from(u16::from_be_bytes(bytes[8..10].try_into().unwrap()));
        if count > 256 || bytes.len() != 20 + count * 36 {
            return Err(invalid());
        }
        let revision = u64::from_be_bytes(bytes[12..20].try_into().unwrap());
        let mut rows = Vec::with_capacity(count);
        for row in bytes[20..].as_chunks::<36>().0 {
            let address = match row[0] {
                4 if row[8..20].iter().all(|value| *value == 0) => {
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
            rows.push(quotaUsage {
                endpoint: endpointBlock {
                    address,
                    protocol,
                    port: u16::from_be_bytes(row[2..4].try_into().unwrap()),
                },
                budgetBytes: u64::from_be_bytes(row[20..28].try_into().unwrap()),
                usedBytes: u64::from_be_bytes(row[28..36].try_into().unwrap()),
            });
        }
        Self::new(revision, &rows, continuity).map_err(|_| invalid())
    }
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid bounded quota record")
}

#[cfg(feature = "policySeal")]
#[path = "quota-sealed.rs"]
mod sealed;
