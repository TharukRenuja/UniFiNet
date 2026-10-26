#![cfg(feature = "policySeal")]
#![allow(non_snake_case)]
use std::io;
use unifinet::control::{
    firewall::subnetBlock,
    flows::{flowPolicy, flowPolicyState, flowPolicyUpdate},
};
use unifinet::system::socketProtocol;
fn update(revision: u64, count: usize) -> flowPolicyUpdate {
    let rule = subnetBlock {
        network: "192.0.2.0".parse().unwrap(),
        prefixLength: 24,
        port: 443,
        protocol: socketProtocol::tcp,
    };
    flowPolicyUpdate::publish {
        policy: flowPolicy::new(revision, &vec![rule; count]).unwrap(),
    }
}
#[test]
fn encryptedCheckpointsRoundTripAndFreshNonceChangesCiphertext() {
    let key = [7; 32];
    let binding = b"fixture.authority.profile";
    let policy = update(9, 1);
    let first = policy.seal(&key, binding).unwrap();
    let second = policy.seal(&key, binding).unwrap();
    assert_ne!(first, second);
    assert_eq!(first.len(), 71);
    let opened = flowPolicyUpdate::openSealed(&first, &key, binding).unwrap();
    assert_eq!(opened.encode().unwrap(), policy.encode().unwrap());
    let revoked = flowPolicyUpdate::revoke { revision: 9 };
    let bytes = revoked.seal(&key, binding).unwrap();
    assert_eq!(bytes.len(), 49);
    assert!(matches!(
        flowPolicyUpdate::openSealed(&bytes, &key, binding).unwrap(),
        flowPolicyUpdate::revoke { revision: 9 }
    ));
}
#[test]
fn wrongKeyBindingOrAnyModifiedByteIsRejected() {
    let key = [3; 32];
    let binding = b"fixture.authority";
    let bytes = update(3, 2).seal(&key, binding).unwrap();
    for offset in 0..bytes.len() {
        let mut changed = bytes.clone();
        changed[offset] ^= 0x40;
        assert!(
            flowPolicyUpdate::openSealed(&changed, &key, binding).is_err(),
            "offset {offset}"
        );
    }
    assert!(flowPolicyUpdate::openSealed(&bytes, &[4; 32], binding).is_err());
    assert!(flowPolicyUpdate::openSealed(&bytes, &key, b"other.authority").is_err());
    for end in 0..bytes.len() {
        assert!(flowPolicyUpdate::openSealed(&bytes[..end], &key, binding).is_err());
    }
    let mut extra = bytes;
    extra.push(0);
    assert!(flowPolicyUpdate::openSealed(&extra, &key, binding).is_err());
}
#[test]
fn encryptedRevocationRestoresWatermarkAndBlocksValidOldCiphertext() {
    let key = [8; 32];
    let binding = b"fixture.recovery";
    let old = update(10, 0).seal(&key, binding).unwrap();
    let mut state = flowPolicyState::default();
    state
        .apply(flowPolicyUpdate::openSealed(&old, &key, binding).unwrap())
        .unwrap();
    state
        .apply(flowPolicyUpdate::revoke { revision: 10 })
        .unwrap();
    let checkpoint = state.checkpoint().unwrap().seal(&key, binding).unwrap();
    let mut recovered = flowPolicyState::default();
    recovered
        .apply(flowPolicyUpdate::openSealed(&checkpoint, &key, binding).unwrap())
        .unwrap();
    assert!(recovered.snapshot().is_none());
    assert!(
        recovered
            .apply(flowPolicyUpdate::openSealed(&old, &key, binding).unwrap())
            .is_err()
    );
    assert_eq!(recovered.revision(), 10);
    assert!(recovered.snapshot().is_none());
    recovered.apply(update(11, 0)).unwrap();
    assert!(recovered.snapshot().is_some());
}
#[test]
fn maximumRecordsAndInvalidEnvelopeBoundsAreExplicit() {
    let key = [9; 32];
    let binding = b"fixture.bounds";
    let policy = update(u64::MAX, 256);
    let bytes = policy.seal(&key, binding).unwrap();
    assert_eq!(bytes.len(), 5681);
    assert_eq!(
        flowPolicyUpdate::openSealed(&bytes, &key, binding)
            .unwrap()
            .encode()
            .unwrap(),
        policy.encode().unwrap()
    );
    for invalid in [vec![], vec![1; 4097]] {
        assert_eq!(
            policy.seal(&key, &invalid).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            flowPolicyUpdate::openSealed(&bytes, &key, &invalid)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    assert!(flowPolicyUpdate::openSealed(&vec![0; 5682], &key, binding).is_err());
    assert!(
        flowPolicyUpdate::revoke { revision: 0 }
            .seal(&key, binding)
            .is_err()
    );
}

#[test]
fn bootstrapRequiresExactIndependentAnchorAndPreservesExhaustion() {
    let key = [6; 32];
    let binding = b"fixture.anchor";
    let bytes = update(20, 1).seal(&key, binding).unwrap();
    for anchor in [0, 19, 21, u64::MAX] {
        let checkpoint = flowPolicyUpdate::openSealed(&bytes, &key, binding).unwrap();
        assert!(flowPolicyState::recover(checkpoint, anchor).is_err());
    }
    let checkpoint = flowPolicyUpdate::openSealed(&bytes, &key, binding).unwrap();
    let restored = flowPolicyState::recover(checkpoint, 20).unwrap();
    assert!(restored.snapshot().is_some());
    assert_eq!(restored.revision(), 20);
    let mut revoked =
        flowPolicyState::recover(flowPolicyUpdate::revoke { revision: u64::MAX }, u64::MAX)
            .unwrap();
    assert!(revoked.snapshot().is_none());
    assert!(revoked.apply(update(u64::MAX, 0)).is_err());
    assert_eq!(revoked.revision(), u64::MAX);
}
