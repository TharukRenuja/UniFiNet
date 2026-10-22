#![cfg(all(feature = "addressControl", target_os = "linux"))]
#![allow(non_snake_case)]
use std::{process::Command, time::Duration};
use unifinet::control::{
    addresses::{addInterfaceAddress, addressSpec, addressTarget},
    networkChangeError,
};
#[test]
#[ignore = "explicit disposable network namespace only"]
fn isolatedAddressCreation() {
    assert_eq!(
        std::env::var("unifinetAddressProof").as_deref(),
        Ok("isolated")
    );
    let original = std::env::var("unifinetAddressOriginalNet").unwrap();
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net")
            .unwrap()
            .to_str()
            .unwrap(),
        original
    );
    let run = |args: &[&str]| {
        let output = Command::new("ip").args(args).output().unwrap();
        assert!(output.status.success(), "native fixture setup/query failed");
        output.stdout
    };
    run(&["link", "add", "addrproof", "type", "dummy"]);
    let index = unsafe { libc::if_nametoindex(c"addrproof".as_ptr()) };
    assert_ne!(index, 0);
    for (address, prefix) in [("192.0.2.17", 24), ("2001:db8::17", 64)] {
        let spec = addressSpec {
            target: addressTarget::linux {
                interfaceIndex: index,
            },
            address: address.parse().unwrap(),
            prefixLength: prefix,
        };
        addInterfaceAddress(Duration::from_secs(3), &spec).unwrap();
        let rows = run(&["-o", "address", "show", "dev", "addrproof"]);
        assert!(
            String::from_utf8(rows)
                .unwrap()
                .contains(&format!("{address}/{prefix}"))
        );
        let error = addInterfaceAddress(Duration::from_secs(3), &spec).unwrap_err();
        let evidence = error
            .get_ref()
            .unwrap()
            .downcast_ref::<networkChangeError>()
            .unwrap();
        assert!(evidence.submissionAttempted);
        assert!(!evidence.nativeAcknowledged);
        assert_eq!(evidence.nativeOsError, Some(libc::EEXIST));
    }
    run(&["link", "del", "addrproof"]);
}
