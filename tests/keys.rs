#![cfg(feature = "policyKeys")]
#![allow(non_snake_case)]
use std::io::ErrorKind;
use unifinet::control::keys::{protectPolicyKey, unprotectPolicyKey};
#[test]
fn malformedBoundsFailBeforeNativeWork() {
    for binding in [vec![], vec![0; 4097]] {
        assert_eq!(
            protectPolicyKey(&[7; 32], &binding).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            unprotectPolicyKey(b"UNFK\x01x", &binding)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
    }
    for blob in [
        vec![],
        b"UNFK\x01".to_vec(),
        b"NOPE\x01x".to_vec(),
        vec![0; 65537],
    ] {
        assert_eq!(
            unprotectPolicyKey(&blob, b"scope").unwrap_err().kind(),
            ErrorKind::InvalidData
        );
    }
    assert_eq!(
        unprotectPolicyKey(b"UNFK\x02x", b"scope")
            .unwrap_err()
            .kind(),
        ErrorKind::Unsupported
    );
}
#[test]
#[cfg(not(target_os = "windows"))]
fn unsupportedHasNoPortablePlaintextFallback() {
    assert_eq!(
        protectPolicyKey(&[7; 32], b"scope").unwrap_err().kind(),
        ErrorKind::Unsupported
    );
    assert_eq!(
        unprotectPolicyKey(b"UNFK\x01x", b"scope")
            .unwrap_err()
            .kind(),
        ErrorKind::Unsupported
    );
}
#[test]
#[cfg(target_os = "windows")]
#[ignore = "Uses current-user native DPAPI profile protection; run explicitly on Windows"]
fn currentUserRoundTripAndBinding() {
    use aes_gcm::{aead::Generate, Aes256Gcm, Key};
    let generated = Key::<Aes256Gcm>::try_generate().unwrap();
    let key: [u8; 32] = generated.as_slice().try_into().unwrap();
    let blob = protectPolicyKey(&key, b"localFixture").unwrap();
    use unifinet::control::flows::{flowPolicy, flowPolicyUpdate};
    let update = flowPolicyUpdate::publish {
        policy: flowPolicy::new(1, &[]).unwrap(),
    };
    let sealed = update.seal(&key, b"localFixture").unwrap();
    let recovered = unprotectPolicyKey(&blob, b"localFixture").unwrap();
    let opened = flowPolicyUpdate::openSealed(&sealed, &recovered, b"localFixture").unwrap();
    assert_eq!(opened.revision(), 1);
    assert_eq!(*unprotectPolicyKey(&blob, b"localFixture").unwrap(), key);
    assert!(unprotectPolicyKey(&blob, b"differentFixture").is_err());
    assert!(unprotectPolicyKey(&blob[..blob.len() - 1], b"localFixture").is_err());
    let mut damaged = blob;
    damaged[5] ^= 1;
    assert!(unprotectPolicyKey(&damaged, b"localFixture").is_err());
}
