#![cfg(feature = "policySeal")]
#![allow(non_snake_case)]
use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, Nonce, Payload},
};
use std::io;
use unifinet::{
    control::{
        firewall::{endpointBlock, quotaUsage},
        flows::flowPolicyUpdate,
        quotaRecord::{quotaCheckpoint, quotaContinuity},
    },
    system::socketProtocol,
};
fn checkpoint(count: usize, continuity: quotaContinuity) -> quotaCheckpoint {
    let rows = (1..=count)
        .map(|port| quotaUsage {
            endpoint: endpointBlock {
                address: if port % 2 == 0 {
                    "2001:db8::1"
                } else {
                    "192.0.2.1"
                }
                .parse()
                .unwrap(),
                port: port as u16,
                protocol: if port % 2 == 0 {
                    socketProtocol::tcp
                } else {
                    socketProtocol::udp
                },
            },
            budgetBytes: 100,
            usedBytes: if port % 2 == 0 { u64::MAX } else { 12 },
        })
        .collect::<Vec<_>>();
    quotaCheckpoint::new(9, &rows, continuity).unwrap()
}
#[test]
fn quotaRoundtripPreservesGapAndUsesFreshNonce() {
    let key = [47; 32];
    let binding = b"fixture.quota.scope.epoch";
    for continuity in [quotaContinuity::continuous, quotaContinuity::gap] {
        let record = checkpoint(2, continuity);
        let first = record.seal(&key, binding).unwrap();
        let second = record.seal(&key, binding).unwrap();
        assert_ne!(&first[5..17], &second[5..17]);
        assert_ne!(first, second);
        assert_eq!(&first[..5], b"UNFZ\x01");
        assert_eq!(
            quotaCheckpoint::openSealed(&first, &key, binding).unwrap(),
            record
        );
        let recovered = quotaCheckpoint::openSealed(&second, &key, binding).unwrap();
        assert_eq!(
            recovered.remainingAllowance(1).unwrap(),
            match continuity {
                quotaContinuity::continuous => Some(0),
                quotaContinuity::gap => None,
            }
        );
    }
}
#[test]
fn modificationsWrongAuthorityAndTruncationFail() {
    let key = [48; 32];
    let binding = b"fixture.quota";
    let bytes = checkpoint(1, quotaContinuity::continuous)
        .seal(&key, binding)
        .unwrap();
    for offset in 0..bytes.len() {
        let mut changed = bytes.clone();
        changed[offset] ^= 0x40;
        assert!(
            quotaCheckpoint::openSealed(&changed, &key, binding).is_err(),
            "offset{offset}"
        );
    }
    for length in 0..bytes.len() {
        assert!(
            quotaCheckpoint::openSealed(&bytes[..length], &key, binding).is_err(),
            "length{length}"
        );
    }
    assert!(quotaCheckpoint::openSealed(&bytes, &[49; 32], binding).is_err());
    assert!(quotaCheckpoint::openSealed(&bytes, &key, b"other.scope").is_err());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(quotaCheckpoint::openSealed(&trailing, &key, binding).is_err());
    let mut future = bytes;
    future[4] = 2;
    assert_eq!(
        quotaCheckpoint::openSealed(&future, &key, binding)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}
#[test]
fn quotaEnvelopeLimitsAndBindingValidation() {
    let key = [50; 32];
    for (count, length) in [(0, 53), (256, 9269)] {
        let record = checkpoint(count, quotaContinuity::gap);
        let bytes = record.seal(&key, b"bounds").unwrap();
        assert_eq!(bytes.len(), length);
        assert_eq!(
            quotaCheckpoint::openSealed(&bytes, &key, b"bounds").unwrap(),
            record
        );
        for binding in [vec![], vec![1; 4097]] {
            assert_eq!(
                record.seal(&key, &binding).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(
                quotaCheckpoint::openSealed(&bytes, &key, &binding)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }
    assert!(quotaCheckpoint::openSealed(&vec![0; 9269 + 1], &key, b"bounds").is_err());
    let binding = vec![1; 4096];
    let record = checkpoint(0, quotaContinuity::continuous);
    let bytes = record.seal(&key, &binding).unwrap();
    assert_eq!(
        quotaCheckpoint::openSealed(&bytes, &key, &binding).unwrap(),
        record
    );
}
#[test]
fn policyAndQuotaEnvelopesCannotCrossDomains() {
    let key = [51; 32];
    let binding = b"same.authority";
    let quota = checkpoint(1, quotaContinuity::continuous)
        .seal(&key, binding)
        .unwrap();
    assert!(flowPolicyUpdate::openSealed(&quota, &key, binding).is_err());
    let mut disguised = quota;
    disguised[..4].copy_from_slice(b"UNFS");
    assert!(flowPolicyUpdate::openSealed(&disguised, &key, binding).is_err());
    let policy = flowPolicyUpdate::revoke { revision: 9 }
        .seal(&key, binding)
        .unwrap();
    assert!(quotaCheckpoint::openSealed(&policy, &key, binding).is_err());
    // A publication-sized envelope also reaches quota authentication after its magic is changed.
    let policy = unifinet::control::flows::flowPolicy::new(
        9,
        &[unifinet::control::firewall::subnetBlock {
            network: "192.0.2.0".parse().unwrap(),
            prefixLength: 24,
            port: 443,
            protocol: socketProtocol::tcp,
        }],
    )
    .unwrap();
    let mut disguised = flowPolicyUpdate::publish { policy }
        .seal(&key, binding)
        .unwrap();
    disguised[..4].copy_from_slice(b"UNFZ");
    assert!(quotaCheckpoint::openSealed(&disguised, &key, binding).is_err());
}
#[test]
fn legacyPolicyCiphertextAndAssociatedDataRemainCompatible() {
    let key = [7; 32];
    let binding = b"fixture.legacy";
    let expected = "554e465301000102030405060708090a0b4dcfaf251c0bd94977b2e59ce2586cf3eada84f47cd627a4e477c910c8a49627";
    let golden = expected
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect::<Vec<_>>();
    let policy = flowPolicyUpdate::revoke { revision: 9 };
    let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
    // Fixed nonce exists only in this legacy-format compatibility fixture.
    let nonce = Nonce::<Aes256Gcm>::try_from(&(0u8..12).collect::<Vec<_>>()[..]).unwrap();
    let mut legacy = b"UNFS\x01".to_vec();
    legacy.extend_from_slice(&nonce);
    let legacyAad = |header: &[u8]| {
        let mut aad = b"unifinet.policy.seal.v1\0".to_vec();
        aad.extend_from_slice(header);
        aad.extend_from_slice(&(binding.len() as u32).to_be_bytes());
        aad.extend_from_slice(binding);
        aad
    };
    let aad = legacyAad(&legacy);
    legacy.extend_from_slice(
        &cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &policy.encode().unwrap(),
                    aad: &aad,
                },
            )
            .unwrap(),
    );
    assert_eq!(legacy, golden);
    assert_eq!(
        flowPolicyUpdate::openSealed(&golden, &key, binding)
            .unwrap()
            .encode()
            .unwrap(),
        policy.encode().unwrap()
    );
    let current = policy.seal(&key, binding).unwrap();
    let nonce = Nonce::<Aes256Gcm>::try_from(&current[5..17]).unwrap();
    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &current[17..],
                aad: &legacyAad(&current[..17]),
            },
        )
        .unwrap();
    assert_eq!(plaintext, policy.encode().unwrap());
}
