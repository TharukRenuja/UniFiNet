#![cfg(feature = "addressControl")]
#![allow(non_snake_case)]
#[cfg(target_os = "linux")]
use std::process::Command;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::time::Duration;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use unifinet::control::{
    addresses::{addInterfaceAddress, addressSpec, addressTarget, removeInterfaceAddress},
    networkChangeError,
};
#[cfg(target_os = "linux")]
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
        let wrong = addressSpec {
            prefixLength: prefix - 1,
            ..spec.clone()
        };
        assert!(removeInterfaceAddress(Duration::from_secs(3), &wrong).is_err());
        removeInterfaceAddress(Duration::from_secs(3), &spec).unwrap();
        assert!(removeInterfaceAddress(Duration::from_secs(3), &spec).is_err());
    }
    let primary = addressSpec {
        target: addressTarget::linux {
            interfaceIndex: index,
        },
        address: "192.0.2.17".parse().unwrap(),
        prefixLength: 24,
    };
    let secondary = addressSpec {
        address: "192.0.2.18".parse().unwrap(),
        ..primary.clone()
    };
    addInterfaceAddress(Duration::from_secs(3), &primary).unwrap();
    addInterfaceAddress(Duration::from_secs(3), &secondary).unwrap();
    let refused = removeInterfaceAddress(Duration::from_secs(3), &primary).unwrap_err();
    assert!(
        !refused
            .get_ref()
            .unwrap()
            .downcast_ref::<networkChangeError>()
            .unwrap()
            .submissionAttempted
    );
    let rows = String::from_utf8(run(&["-o", "address", "show", "dev", "addrproof"])).unwrap();
    assert!(rows.contains("192.0.2.17/24") && rows.contains("192.0.2.18/24"));
    removeInterfaceAddress(Duration::from_secs(3), &secondary).unwrap();
    removeInterfaceAddress(Duration::from_secs(3), &primary).unwrap();
    run(&["link", "del", "addrproof"]);
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "explicit dedicated macOS interface only"]
fn dedicatedMacAddressRoundtrip() {
    use unifinet::system::interfaces::listScopedInterfaceAddresses;
    assert_eq!(
        std::env::var("unifinetAddressProof").as_deref(),
        Ok("dedicated")
    );
    let name = std::env::var("unifinetAddressInterface").unwrap();
    let address = std::env::var("unifinetAddressValue")
        .unwrap()
        .parse()
        .unwrap();
    let prefix: u8 = std::env::var("unifinetAddressPrefix")
        .unwrap()
        .parse()
        .unwrap();
    let spec = addressSpec {
        target: addressTarget::macos {
            interfaceName: name.clone(),
        },
        address,
        prefixLength: prefix,
    };
    let present = || {
        let snapshot = listScopedInterfaceAddresses(16384).unwrap();
        assert!(!snapshot.truncated);
        snapshot
            .records
            .iter()
            .any(|row| row.name == name && row.address == address)
    };
    assert!(!present(), "Refuse pre-existing address");
    if let Err(error) = addInterfaceAddress(Duration::from_secs(5), &spec) {
        eprintln!(
            "Create failed or indeterminate: {:?}; inspect native state manually",
            error
                .get_ref()
                .and_then(|value| value.downcast_ref::<networkChangeError>())
        );
        panic!("No blind cleanup after unsuccessful creation");
    }
    let duplicate = addInterfaceAddress(Duration::from_secs(5), &spec);
    let wrong = addressSpec {
        prefixLength: if prefix == 0 { 1 } else { prefix - 1 },
        ..spec.clone()
    };
    let refused = removeInterfaceAddress(Duration::from_secs(5), &wrong);
    let cleanup = removeInterfaceAddress(Duration::from_secs(5), &spec);
    if let Err(ref error) = cleanup {
        eprintln!(
            "Cleanup failed or indeterminate: {:?}; inspect native state manually",
            error
                .get_ref()
                .and_then(|value| value.downcast_ref::<networkChangeError>())
        );
    }
    cleanup.unwrap();
    let duplicate = duplicate.unwrap_err();
    assert_eq!(duplicate.kind(), std::io::ErrorKind::AlreadyExists);
    assert!(
        !duplicate
            .get_ref()
            .unwrap()
            .downcast_ref::<networkChangeError>()
            .unwrap()
            .submissionAttempted
    );
    let refused = refused.unwrap_err();
    assert!(
        !refused
            .get_ref()
            .unwrap()
            .downcast_ref::<networkChangeError>()
            .unwrap()
            .submissionAttempted
    );
    assert!(!present());
}
