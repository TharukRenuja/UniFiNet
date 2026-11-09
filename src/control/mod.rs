//! Explicit native changes; callers must authenticate and authorize control requests.
#![allow(non_snake_case, non_camel_case_types)]
#[cfg(any(
    feature = "interfaceControl",
    all(feature = "vpnControl", any(target_os = "linux", windows, test)),
    all(feature = "wifiControl", not(target_os = "macos")),
    all(feature = "dnsControl", not(target_os = "macos"))
))]
use std::{io, time::Instant};
#[cfg(all(
    feature = "hostPolicy",
    feature = "trafficObserve",
    feature = "processInfo"
))]
#[path = "execution-scope.rs"]
pub mod executionScope;
#[cfg(all(feature = "hostPolicy", feature = "trafficObserve"))]
pub mod executions;
#[cfg(feature = "firewall")]
pub mod firewall;
#[cfg(feature = "interfaceControl")]
pub mod interfaces;

/// A failed or late request may already have changed network state. Never retry blindly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct networkChangeError {
    pub submissionAttempted: bool,
    pub nativeAcknowledged: bool,
    pub nativeOsError: Option<i32>,
}
impl std::fmt::Display for networkChangeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Native network operation failed or exceeded its deadline")
    }
}
impl std::error::Error for networkChangeError {}

#[cfg(any(
    feature = "interfaceControl",
    all(feature = "vpnControl", any(target_os = "linux", windows, test)),
    all(feature = "wifiControl", not(target_os = "macos")),
    all(feature = "dnsControl", not(target_os = "macos"))
))]
pub(crate) fn finishChange(
    deadline: Instant,
    result: io::Result<()>,
    attempted: bool,
    acknowledged: bool,
) -> io::Result<()> {
    let expired = crate::system::timeout::remaining(deadline).is_err();
    let result = match result {
        Ok(()) if expired => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Network change deadline expired",
        )),
        result => result,
    };
    result.map_err(|error| {
        io::Error::new(
            if expired {
                io::ErrorKind::TimedOut
            } else {
                error.kind()
            },
            networkChangeError {
                submissionAttempted: attempted,
                nativeAcknowledged: acknowledged,
                nativeOsError: error.raw_os_error(),
            },
        )
    })
}

#[cfg(all(test, feature = "interfaceControl"))]
mod checks {
    use super::*;
    #[test]
    fn lateNativeFailurePreservesCodeAndAcknowledgement() {
        let deadline = Instant::now();
        for acknowledged in [false, true] {
            let error = finishChange(
                deadline,
                Err(io::Error::from_raw_os_error(5)),
                true,
                acknowledged,
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            let detail = error
                .get_ref()
                .unwrap()
                .downcast_ref::<networkChangeError>()
                .unwrap();
            assert!(detail.submissionAttempted);
            assert_eq!(detail.nativeAcknowledged, acknowledged);
            assert_eq!(detail.nativeOsError, Some(5));
        }
        let error = finishChange(deadline, Ok(()), true, true).unwrap_err();
        assert!(
            error
                .get_ref()
                .unwrap()
                .downcast_ref::<networkChangeError>()
                .unwrap()
                .nativeAcknowledged
        );
    }
}

#[cfg(feature = "routeControl")]
pub mod routes;

#[cfg(feature = "addressControl")]
pub mod addresses;

#[cfg(feature = "dnsControl")]
pub mod dns;

#[cfg(feature = "wifiControl")]
pub mod wifi;

#[cfg(feature = "tunnel")]
pub mod tunnels;

#[cfg(feature = "queueControl")]
pub mod queues;

#[cfg(feature = "firewall")]
pub mod flows;

#[cfg(feature = "firewall")]
#[path = "quota-record.rs"]
pub mod quotaRecord;

#[cfg(feature = "macosFilter")]
pub mod filter;

#[cfg(feature = "policySeal")]
mod envelope;

#[cfg(feature = "policyStore")]
pub mod storage;

#[cfg(feature = "policyStore")]
#[path = "quota-storage.rs"]
pub mod quotaStorage;

#[cfg(feature = "policyStore")]
pub mod recovery;

#[cfg(feature = "policyStore")]
pub mod revision;

#[cfg(feature = "policyKeys")]
pub mod keys;

#[cfg(feature = "policySecret")]
pub mod secret;

#[cfg(feature = "policyKeychain")]
pub mod keychain;

#[cfg(feature = "packetQuota")]
#[path = "packet-quota.rs"]
pub mod packetQuota;

#[cfg(all(feature = "macosPacket", target_os = "macos"))]
pub use crate::platform::macos::packetProvider::{
    macosPacketController, registerMacosLedgerPacketProvider, registerMacosManagedPacketProvider,
    registerMacosPacketProvider, registerMacosReservedPacketProvider, startMacosPacketExtension,
};

#[cfg(feature = "macosPacket")]
#[path = "packet-filter.rs"]
pub mod packetFilter;
#[cfg(feature = "packetQuota")]
#[path = "packet-policy.rs"]
pub mod packetPolicy;

#[cfg(feature = "packetPacing")]
#[path = "packet-pacing.rs"]
pub mod packetPacing;

#[cfg(feature = "policyStore")]
#[path = "ledger-storage.rs"]
pub mod ledgerStorage;
#[cfg(feature = "firewall")]
#[path = "quota-ledger.rs"]
pub mod quotaLedger;
#[cfg(feature = "policyStore")]
#[path = "quota-recovery.rs"]
pub mod quotaRecovery;

#[cfg(feature = "firewall")]
pub mod lease;

#[cfg(feature = "windowsPacket")]
#[path = "windows-packet.rs"]
pub mod windowsPacket;

#[cfg(any(feature = "wifiControl", feature = "vpnControl"))]
mod manager;
#[cfg(feature = "vpnControl")]
pub mod vpn;

#[cfg(feature = "actionAuth")]
pub mod authorization;
