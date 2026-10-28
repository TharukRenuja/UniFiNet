#![allow(non_snake_case)]

use std::{
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
use unifinet::system::dns::resolveHost;

#[test]
fn literalAddressesAndInvalidInput() {
    let ipv4 = resolveHost("127.0.0.1", 443).unwrap();
    assert_eq!(ipv4.len(), 1);
    assert_eq!(ipv4[0].ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(ipv4[0].port(), 443);
    let ipv6 = resolveHost("::1", 53).unwrap();
    assert_eq!(ipv6.len(), 1);
    assert_eq!(ipv6[0].ip(), IpAddr::V6(Ipv6Addr::LOCALHOST));
    assert_eq!(ipv6[0].port(), 53);
    for invalid in ["", "host\0name"] {
        assert_eq!(
            resolveHost(invalid, 443).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }
}

#[test]
#[cfg(feature = "legacyAccounting")]
fn originalEngineExportsStillComposeWithNewModules() {
    let engine = unifinet::observationCore::new(
        "compatibility-check".into(),
        unifinet::measurementContext {
            byteBasis: "syntheticCounterV1".into(),
            processTimeBasis: "syntheticClockV1".into(),
        },
    )
    .unwrap();
    let _: &unifinet::observe::accounting::observationCore = &engine;
    assert_eq!(engine.getStatus()["state"], "starting");
    #[cfg(feature = "interfaces")]
    {
        let oldPath: fn() -> std::io::Result<Vec<unifinet::interfaces::interfaceAddress>> =
            unifinet::interfaces::listInterfaceAddresses;
        let _: fn() -> std::io::Result<Vec<unifinet::system::interfaces::interfaceAddress>> =
            oldPath;
    }
}

#[cfg(feature = "transportAsync")]
#[test]
fn asynchronousOsResolutionHasExplicitBounds() {
    use std::time::Duration;
    use unifinet::system::dns::resolveHostAsync;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            for host in ["127.0.0.1", "::1"] {
                let expected = resolveHost(host, 443).unwrap();
                let result = resolveHostAsync(host, 443, Duration::from_secs(1), 1)
                    .await
                    .unwrap();
                assert_eq!(result.addresses, expected);
                assert!(!result.truncated);
            }
            for (host, timeout, limit) in [
                ("", Duration::from_secs(1), 1),
                ("bad\0host", Duration::from_secs(1), 1),
                ("127.0.0.1", Duration::ZERO, 1),
                ("127.0.0.1", Duration::MAX, 1),
                ("127.0.0.1", Duration::from_secs(1), 0),
                ("127.0.0.1", Duration::from_secs(1), 16385),
            ] {
                assert_eq!(
                    resolveHostAsync(host, 443, timeout, limit)
                        .await
                        .unwrap_err()
                        .kind(),
                    ErrorKind::InvalidInput
                );
            }
        });
}
