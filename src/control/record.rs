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
    if bytes.len() > 256 * 22 || !bytes.len().is_multiple_of(22) {
        return Err(invalid());
    }
    let mut rules = Vec::with_capacity(bytes.len() / 22);
    for row in bytes.as_chunks::<22>().0 {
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

/// Portable publication or revocation. Decoding authenticates neither the author nor its revision.
pub enum flowPolicyUpdate {
    publish { policy: flowPolicy },
    revoke { revision: u64 },
}
impl flowPolicyUpdate {
    pub fn revision(&self) -> u64 {
        match self {
            Self::publish { policy } => policy.revision,
            Self::revoke { revision } => *revision,
        }
    }
    /// Versioned complete update,16..5648 bytes. A revocation carries no rules.
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        if self.revision() == 0 {
            return Err(invalid());
        }
        let mut bytes = match self {
            Self::publish { policy } => policy.encode(),
            Self::revoke { revision } => {
                let mut bytes = vec![0; 16];
                bytes[4] = 1;
                bytes[8..16].copy_from_slice(&revision.to_be_bytes());
                bytes
            }
        };
        bytes[..4].copy_from_slice(b"UNFU");
        bytes[5] = match self {
            Self::publish { .. } => 1,
            Self::revoke { .. } => 2,
        };
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if !(16..=5648).contains(&bytes.len()) || &bytes[..4] != b"UNFU" {
            return Err(invalid());
        }
        if bytes[4] != 1 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Unsupported policy update version",
            ));
        }
        let count = usize::from(u16::from_be_bytes(bytes[6..8].try_into().unwrap()));
        let revision = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
        if revision == 0 || count > 256 || bytes.len() != 16 + 22 * count {
            return Err(invalid());
        }
        match bytes[5] {
            1 => Ok(Self::publish {
                policy: flowPolicy::new(revision, &decodeRules(&bytes[16..])?)
                    .map_err(|_| invalid())?,
            }),
            2 if count == 0 => Ok(Self::revoke { revision }),
            _ => Err(invalid()),
        }
    }
}
impl super::flowPolicyState {
    /// Bootstrap from an authenticated checkpoint matching a separately trusted durable revision.
    /// Rejects zero, rollback and ahead-of-anchor data. No I/O, native enforcement or authority
    /// verification occurs here; never accept the anchor from the same untrusted record.
    pub fn recover(update: flowPolicyUpdate, trustedRevision: u64) -> io::Result<Self> {
        if trustedRevision == 0 || update.revision() != trustedRevision {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Policy checkpoint does not match its trusted revision",
            ));
        }
        let mut state = Self::default();
        state.apply(update)?;
        Ok(state)
    }
    /// Copies a bounded publication or revocation checkpoint; zero/uninitialized state is None.
    /// This does not persist, authenticate or advance the state.
    pub fn checkpoint(&self) -> Option<flowPolicyUpdate> {
        match &self.policy {
            Some(policy) => Some(flowPolicyUpdate::publish {
                policy: flowPolicy {
                    revision: policy.revision,
                    rules: policy.rules.clone(),
                },
            }),
            None if self.revision != 0 => Some(flowPolicyUpdate::revoke {
                revision: self.revision,
            }),
            None => None,
        }
    }
    /// Apply an already-authorized update using the existing replay/revocation guards.
    /// Decode/decryption is not action approval. Rejection preserves current state.
    pub fn apply(&mut self, update: flowPolicyUpdate) -> io::Result<()> {
        match update {
            flowPolicyUpdate::publish { policy } => self.publish(policy),
            flowPolicyUpdate::revoke { revision } => self.revoke(revision),
        }
    }
}
