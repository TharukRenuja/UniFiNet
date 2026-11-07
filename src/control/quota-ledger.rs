//! Write-ahead reservations, not measured consumption. A host must durably commit and
//! independently anchor each revision before installing its one-shot replacement lease.
#![allow(non_snake_case, non_camel_case_types)]
use super::firewall::{endpointBlock, endpointQuota, validateEndpointQuotas};
use crate::system::socketProtocol;
use std::{
    fmt, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

#[derive(Clone, PartialEq, Eq)]
pub struct quotaReservation {
    endpoint: endpointBlock,
    budgetBytes: u64,
    reservedBytes: u64,
}
impl quotaReservation {
    pub fn endpoint(&self) -> &endpointBlock {
        &self.endpoint
    }
    pub fn budgetBytes(&self) -> u64 {
        self.budgetBytes
    }
    pub fn reservedBytes(&self) -> u64 {
        self.reservedBytes
    }
}
pub struct quotaAllowance {
    endpoint: endpointBlock,
    allowanceBytes: u64,
}
impl quotaAllowance {
    pub fn endpoint(&self) -> &endpointBlock {
        &self.endpoint
    }
    pub fn allowanceBytes(&self) -> u64 {
        self.allowanceBytes
    }
}
/// Complete replacement selector set. Zero allowances continue denying those selectors.
/// Ownership alone does not prevent replay; the host must enforce epoch/revision authority.
pub struct quotaLease {
    epoch: [u8; 16],
    revision: u64,
    rows: Vec<quotaAllowance>,
}
impl quotaLease {
    pub fn epoch(&self) -> [u8; 16] {
        self.epoch
    }
    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn rows(&self) -> &[quotaAllowance] {
        &self.rows
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct quotaLedger {
    epoch: [u8; 16],
    revision: u64,
    rows: Vec<quotaReservation>,
}
impl fmt::Debug for quotaLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("quotaLedger")
            .field("revision", &self.revision)
            .field("rowCount", &self.rows.len())
            .finish()
    }
}
impl quotaLedger {
    /// Explicit fresh epoch/budget authority belongs to the caller; never infer a reset on restart.
    pub fn new(epoch: [u8; 16], revision: u64, quotas: &[endpointQuota]) -> io::Result<Self> {
        if epoch == [0; 16] || revision == 0 {
            return Err(input());
        }
        validateEndpointQuotas(quotas)?;
        Ok(Self {
            epoch,
            revision,
            rows: quotas
                .iter()
                .map(|q| quotaReservation {
                    endpoint: q.endpoint.clone(),
                    budgetBytes: q.budgetBytes,
                    reservedBytes: 0,
                })
                .collect(),
        })
    }
    pub fn epoch(&self) -> [u8; 16] {
        self.epoch
    }
    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn rows(&self) -> &[quotaReservation] {
        &self.rows
    }
    /// Burn a positive allowance before use. There is no refund; replacing a lease burns
    /// its unused remainder. The host must quiesce every previous lease for this scope.
    pub fn reserve(&self, index: usize, amount: u64) -> io::Result<(Self, quotaLease)> {
        let row = self.rows.get(index).ok_or_else(input)?;
        if amount == 0 || amount > row.budgetBytes - row.reservedBytes {
            return Err(input());
        }
        let revision = self.revision.checked_add(1).ok_or_else(input)?;
        let mut next = self.clone();
        next.revision = revision;
        next.rows[index].reservedBytes += amount;
        let rows = self
            .rows
            .iter()
            .enumerate()
            .map(|(i, row)| quotaAllowance {
                endpoint: row.endpoint.clone(),
                allowanceBytes: if i == index { amount } else { 0 },
            })
            .collect();
        Ok((
            next,
            quotaLease {
                epoch: self.epoch,
                revision,
                rows,
            },
        ))
    }
    /// Sensitive unauthenticated UNFL v1,40..=9256 bytes. Decoding never recovers a lease.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(40 + self.rows.len() * 36);
        bytes.extend_from_slice(b"UNFL");
        bytes.extend_from_slice(&[1, 0, 0, 0]);
        bytes.extend_from_slice(&(self.rows.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&[0; 2]);
        bytes.extend_from_slice(&self.revision.to_be_bytes());
        bytes.extend_from_slice(&self.epoch);
        bytes.extend_from_slice(&[0; 4]);
        for row in &self.rows {
            bytes.push(if row.endpoint.address.is_ipv4() { 4 } else { 6 });
            bytes.push(match row.endpoint.protocol {
                socketProtocol::tcp => 6,
                socketProtocol::udp => 17,
            });
            bytes.extend_from_slice(&row.endpoint.port.to_be_bytes());
            match row.endpoint.address {
                IpAddr::V4(a) => {
                    bytes.extend_from_slice(&a.octets());
                    bytes.extend_from_slice(&[0; 12]);
                }
                IpAddr::V6(a) => bytes.extend_from_slice(&a.octets()),
            }
            bytes.extend_from_slice(&row.budgetBytes.to_be_bytes());
            bytes.extend_from_slice(&row.reservedBytes.to_be_bytes());
        }
        bytes
    }
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if !(40..=9256).contains(&bytes.len()) || &bytes[..4] != b"UNFL" {
            return Err(invalid());
        }
        if bytes[4] != 1 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Unsupported quota ledger version",
            ));
        }
        if bytes[5..8] != [0; 3] || bytes[10..12] != [0; 2] || bytes[36..40] != [0; 4] {
            return Err(invalid());
        }
        let count = u16::from_be_bytes(bytes[8..10].try_into().unwrap()) as usize;
        if count > 256 || bytes.len() != 40 + count * 36 {
            return Err(invalid());
        }
        let revision = u64::from_be_bytes(bytes[12..20].try_into().unwrap());
        let epoch = bytes[20..36].try_into().unwrap();
        let mut quotas = Vec::with_capacity(count);
        let mut reservations = Vec::with_capacity(count);
        for row in bytes[40..].as_chunks::<36>().0 {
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
            let budgetBytes = u64::from_be_bytes(row[20..28].try_into().unwrap());
            let reservedBytes = u64::from_be_bytes(row[28..36].try_into().unwrap());
            if reservedBytes > budgetBytes {
                return Err(invalid());
            }
            quotas.push(endpointQuota {
                endpoint: endpointBlock {
                    address,
                    protocol,
                    port: u16::from_be_bytes(row[2..4].try_into().unwrap()),
                },
                budgetBytes,
            });
            reservations.push(reservedBytes);
        }
        let mut ledger = Self::new(epoch, revision, &quotas).map_err(|_| invalid())?;
        for (row, reservedBytes) in ledger.rows.iter_mut().zip(reservations) {
            row.reservedBytes = reservedBytes;
        }
        Ok(ledger)
    }
    #[cfg(feature = "policySeal")]
    pub fn seal(&self, key: &[u8; 32], binding: &[u8]) -> io::Result<Vec<u8>> {
        super::envelope::validateBinding(binding)?;
        let plaintext = zeroize::Zeroizing::new(self.encode());
        super::envelope::seal(
            &plaintext,
            key,
            binding,
            b"UNFW",
            b"unifinet.quota.ledger.seal.v1\0",
            40..=9256,
        )
    }
    /// Authentication does not prove freshness or authorize an epoch reset or native grant.
    #[cfg(feature = "policySeal")]
    pub fn openSealed(bytes: &[u8], key: &[u8; 32], binding: &[u8]) -> io::Result<Self> {
        let plaintext = super::envelope::open(
            bytes,
            key,
            binding,
            b"UNFW",
            b"unifinet.quota.ledger.seal.v1\0",
            40..=9256,
        )?;
        Self::decode(&plaintext)
    }
}
fn input() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "Invalid quota reservation")
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid bounded quota ledger")
}
