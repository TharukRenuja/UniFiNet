//! Versioned bounded records for Apple's managed filter configuration, not authentication.
#![allow(non_snake_case, non_camel_case_types)]
use super::{flowPolicy, macosFilterAction, macosFilterFallback};
use crate::{control::firewall::subnetBlock, system::socketProtocol};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
/// A complete immutable publication or explicit revocation. Encoding is not encryption/signing.
pub enum macosFilterPolicyUpdate {
    publish {
        policy: flowPolicy,
        fallback: macosFilterFallback,
    },
    revoke {
        revision: u64,
    },
}
impl macosFilterPolicyUpdate {
    pub fn revision(&self) -> u64 {
        match self {
            Self::publish { policy, .. } => policy.revision,
            Self::revoke { revision } => *revision,
        }
    }
    /// At most5650 bytes; no I/O. Numeric networks/ports remain sensitive policy data.
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        if self.revision() == 0 {
            return Err(invalid());
        }
        let (kind, flags, rules): (u8, u8, &[subnetBlock]) = match self {
            Self::publish { policy, fallback } => (
                1,
                u8::from(fallback.insufficientEvidence == macosFilterAction::allow)
                    | (u8::from(fallback.outOfScope == macosFilterAction::allow) << 1),
                &policy.rules,
            ),
            Self::revoke { .. } => (2, 0, &[]),
        };
        let mut bytes = Vec::with_capacity(18 + rules.len() * 22);
        bytes.extend_from_slice(b"UNFP");
        bytes.extend_from_slice(&[1, kind, flags, 0]);
        bytes.extend_from_slice(&self.revision().to_be_bytes());
        bytes.extend_from_slice(&(rules.len() as u16).to_be_bytes());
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
        Ok(bytes)
    }
    /// Strict schema/length/count validation before bounded allocation; unknown versions fail.
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if !(18..=5650).contains(&bytes.len())
            || &bytes[..4] != b"UNFP"
            || bytes[7] != 0
            || bytes[6] & !3 != 0
        {
            return Err(invalid());
        }
        if bytes[4] != 1 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Unsupported filter policy record version",
            ));
        }
        let revision = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
        let count = usize::from(u16::from_be_bytes(bytes[16..18].try_into().unwrap()));
        if revision == 0 || count > 256 || bytes.len() != 18 + count * 22 {
            return Err(invalid());
        }
        if bytes[5] == 2 {
            if count != 0 || bytes[6] != 0 {
                return Err(invalid());
            }
            return Ok(Self::revoke { revision });
        }
        if bytes[5] != 1 {
            return Err(invalid());
        }
        let mut rules = Vec::with_capacity(count);
        for row in bytes[18..].chunks_exact(22) {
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
        let policy = flowPolicy::new(revision, &rules).map_err(|_| invalid())?;
        Ok(Self::publish {
            policy,
            fallback: macosFilterFallback {
                insufficientEvidence: action(bytes[6] & 1 != 0),
                outOfScope: action(bytes[6] & 2 != 0),
            },
        })
    }
}
fn action(allow: bool) -> macosFilterAction {
    if allow {
        macosFilterAction::allow
    } else {
        macosFilterAction::drop
    }
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid bounded filter policy record",
    )
}
#[cfg(test)]
mod checks {
    use super::*;
    fn update() -> macosFilterPolicyUpdate {
        macosFilterPolicyUpdate::publish {
            policy: flowPolicy::new(
                7,
                &[
                    subnetBlock {
                        network: "192.0.2.0".parse().unwrap(),
                        prefixLength: 24,
                        port: 443,
                        protocol: socketProtocol::tcp,
                    },
                    subnetBlock {
                        network: "2001:db8::".parse().unwrap(),
                        prefixLength: 32,
                        port: 53,
                        protocol: socketProtocol::udp,
                    },
                ],
            )
            .unwrap(),
            fallback: macosFilterFallback {
                insufficientEvidence: macosFilterAction::drop,
                outOfScope: macosFilterAction::allow,
            },
        }
    }
    #[test]
    fn completeRoundTripAndRevocationAreExact() {
        let bytes = update().encode().unwrap();
        let parsed = macosFilterPolicyUpdate::decode(&bytes).unwrap();
        assert_eq!(parsed.encode().unwrap(), bytes);
        assert_eq!(parsed.revision(), 7);
        let macosFilterPolicyUpdate::publish { policy, fallback } = parsed else {
            panic!("wrong kind")
        };
        assert_eq!(policy.rules.len(), 2);
        assert_eq!(fallback.outOfScope, macosFilterAction::allow);
        let maximum = macosFilterPolicyUpdate::publish {
            policy: flowPolicy::new(9, &vec![policy.rules[0].clone(); 256]).unwrap(),
            fallback,
        }
        .encode()
        .unwrap();
        assert_eq!(maximum.len(), 5650);
        assert_eq!(
            macosFilterPolicyUpdate::decode(&maximum)
                .unwrap()
                .encode()
                .unwrap(),
            maximum
        );

        for revision in [1, u64::MAX] {
            let bytes = macosFilterPolicyUpdate::revoke { revision }
                .encode()
                .unwrap();
            assert!(
                matches!(macosFilterPolicyUpdate::decode(&bytes).unwrap(), macosFilterPolicyUpdate::revoke { revision: actual } if actual == revision)
            );
        }
        assert!(
            macosFilterPolicyUpdate::revoke { revision: 0 }
                .encode()
                .is_err()
        );
    }
    #[test]
    fn malformedOrPartialRecordsNeverBecomePolicy() {
        let bytes = update().encode().unwrap();
        for end in 0..bytes.len() {
            assert!(macosFilterPolicyUpdate::decode(&bytes[..end]).is_err());
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(macosFilterPolicyUpdate::decode(&trailing).is_err());
        for (offset, value) in [
            (0, 0),
            (4, 2),
            (5, 3),
            (6, 4),
            (7, 1),
            (16, 255),
            (18, 5),
            (19, 33),
            (20, 0),
            (21, 1),
            (27, 1),
            (28, 1),
        ] {
            let mut changed = bytes.clone();
            changed[offset] = value;
            assert!(
                macosFilterPolicyUpdate::decode(&changed).is_err(),
                "offset {offset}"
            );
        }
        let mut zero = bytes;
        zero[8..16].fill(0);
        assert!(macosFilterPolicyUpdate::decode(&zero).is_err());
        assert!(macosFilterPolicyUpdate::decode(&vec![0; 5651]).is_err());
    }
}
