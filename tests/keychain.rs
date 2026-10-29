#![cfg(feature = "policyKeychain")]
#![allow(non_snake_case)]
use unifinet::control::keychain::{createPolicyKey, deletePolicyKey, readPolicyKey};
#[test]
fn invalidScopeFailsBeforeNativeWork() {
    for (group, service, account) in [
        ("", "s", "a"),
        ("TEAM.*", "s", "a"),
        ("TEAM.group", "", "a"),
        ("TEAM.group", "s", ""),
        ("TEAM.group", "s\0x", "a"),
    ] {
        assert_eq!(
            createPolicyKey(group, service, account, &[1; 32])
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            readPolicyKey(group, service, account).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            deletePolicyKey(group, service, account).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }
}
#[cfg(not(target_os = "macos"))]
#[test]
fn unsupportedDoesNotPretendToCreateKeys() {
    assert_eq!(
        createPolicyKey("TEAM.group", "s", "a", &[1; 32])
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::Unsupported
    );
    assert_eq!(
        readPolicyKey("TEAM.group", "s", "a").unwrap_err().kind(),
        std::io::ErrorKind::Unsupported
    );
    assert_eq!(
        deletePolicyKey("TEAM.group", "s", "a").unwrap_err().kind(),
        std::io::ErrorKind::Unsupported
    );
}
#[cfg(target_os = "macos")]
#[test]
#[ignore = "Explicit native Keychain write/delete; requires entitled signed host and unifinetKeychainProof=run"]
fn nativeExclusiveKeyLifecycle() {
    use std::io::ErrorKind;
    assert_eq!(std::env::var("unifinetKeychainProof").as_deref(), Ok("run"));
    assert_ne!(
        unsafe { libc::geteuid() },
        0,
        "Use the ordinary entitled account"
    );
    let group =
        std::env::var("unifinetKeychainGroup").expect("Supply the exact entitled access group");
    let account = format!(
        "proof-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let service = "native-proof";
    assert_eq!(
        readPolicyKey(&group, service, &account).unwrap_err().kind(),
        ErrorKind::NotFound
    );
    createPolicyKey(&group, service, &account, &[41; 32]).unwrap();
    #[allow(non_camel_case_types)]
    struct keyCleanup<'a> {
        group: &'a str,
        service: &'a str,
        account: &'a str,
        created: bool,
    }
    impl Drop for keyCleanup<'_> {
        fn drop(&mut self) {
            if self.created {
                let _ = deletePolicyKey(self.group, self.service, self.account);
            }
        }
    }
    let mut cleanup = keyCleanup {
        group: &group,
        service,
        account: &account,
        created: true,
    };
    assert_eq!(
        createPolicyKey(&group, service, &account, &[42; 32])
            .unwrap_err()
            .kind(),
        ErrorKind::AlreadyExists
    );
    assert!(&*readPolicyKey(&group, service, &account).unwrap() == &[41; 32]);
    assert_eq!(
        readPolicyKey(&group, "other-proof", &account)
            .unwrap_err()
            .kind(),
        ErrorKind::NotFound
    );
    deletePolicyKey(&group, service, &account).unwrap();
    cleanup.created = false;
    assert_eq!(
        readPolicyKey(&group, service, &account).unwrap_err().kind(),
        ErrorKind::NotFound
    );
    assert_eq!(
        deletePolicyKey(&group, service, &account)
            .unwrap_err()
            .kind(),
        ErrorKind::NotFound
    );
}
