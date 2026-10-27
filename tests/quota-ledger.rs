#![cfg(feature = "firewall")]
#![allow(non_snake_case)]
use unifinet::{
    control::{
        firewall::{endpointBlock, endpointQuota},
        quotaLedger::quotaLedger,
    },
    system::socketProtocol,
};
fn quotas() -> Vec<endpointQuota> {
    vec![
        endpointQuota {
            endpoint: endpointBlock {
                address: "192.0.2.9".parse().unwrap(),
                protocol: socketProtocol::udp,
                port: 53,
            },
            budgetBytes: 100,
        },
        endpointQuota {
            endpoint: endpointBlock {
                address: "2001:db8::9".parse().unwrap(),
                protocol: socketProtocol::tcp,
                port: 443,
            },
            budgetBytes: 200,
        },
    ]
}
#[test]
fn reservationsBurnCompleteReplacementAllowances() {
    let ledger = quotaLedger::new([7; 16], 1, &quotas()).unwrap();
    let (next, lease) = ledger.reserve(0, 60).unwrap();
    assert_eq!(ledger.rows()[0].reservedBytes(), 0);
    assert_eq!(next.rows()[0].reservedBytes(), 60);
    assert_eq!(lease.epoch(), [7; 16]);
    assert_eq!(lease.revision(), 2);
    assert_eq!(lease.rows().len(), 2);
    assert_eq!(lease.rows()[0].allowanceBytes(), 60);
    assert_eq!(lease.rows()[1].allowanceBytes(), 0);
    assert_eq!(lease.rows()[1].endpoint(), &quotas()[1].endpoint);
    let (last, lease) = next.reserve(1, 200).unwrap();
    assert_eq!(lease.rows()[0].allowanceBytes(), 0);
    assert_eq!(last.rows()[0].reservedBytes(), 60);
    assert_eq!(last.rows()[1].budgetBytes(), 200);
    assert!(last.reserve(0, 41).is_err());
    assert!(last.reserve(1, 1).is_err());
    assert!(last.reserve(0, 0).is_err());
    assert!(last.reserve(2, 1).is_err());
    let (exhausted, _) = last.reserve(0, 40).unwrap();
    assert!(exhausted.reserve(0, 1).is_err());
    assert_eq!(quotaLedger::decode(&last.encode()).unwrap(), last);
    let debug = format!("{last:?}");
    for sensitive in [
        "192.0.2",
        "2001:db8",
        "epoch",
        "reservedBytes",
        "budgetBytes",
    ] {
        assert!(!debug.contains(sensitive));
    }
    assert!(
        quotaLedger::new([7; 16], u64::MAX, &quotas())
            .unwrap()
            .reserve(0, 1)
            .is_err()
    );
}
#[test]
fn invalidAuthorityAndSelectorsRejected() {
    assert!(quotaLedger::new([0; 16], 1, &quotas()).is_err());
    assert!(quotaLedger::new([1; 16], 0, &quotas()).is_err());
    let mut rows = quotas();
    rows.push(rows[0].clone());
    assert!(quotaLedger::new([1; 16], 1, &rows).is_err());
    for budget in [0, u64::MAX] {
        let mut rows = quotas();
        rows[0].budgetBytes = budget;
        assert!(quotaLedger::new([1; 16], 1, &rows).is_err());
    }
    let mut rows = quotas();
    rows[0].endpoint.port = 0;
    assert!(quotaLedger::new([1; 16], 1, &rows).is_err());
    assert_eq!(
        quotaLedger::new([1; 16], 1, &[]).unwrap().encode().len(),
        40
    );
}
#[test]
fn strictBoundedEncoding() {
    let (ledger, _) = quotaLedger::new([9; 16], 2, &quotas())
        .unwrap()
        .reserve(1, 200)
        .unwrap();
    let encoded = ledger.encode();
    assert_eq!(encoded.len(), 112);
    assert_eq!(&encoded[..4], b"UNFL");
    for length in 0..encoded.len() {
        assert!(
            quotaLedger::decode(&encoded[..length]).is_err(),
            "prefix {length}"
        );
    }
    for offset in [0, 4, 5, 6, 7, 8, 9, 10, 11, 36, 37, 38, 39, 40, 41, 48] {
        let mut bad = encoded.clone();
        bad[offset] ^= 0x80;
        assert!(quotaLedger::decode(&bad).is_err(), "offset {offset}");
    }
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(quotaLedger::decode(&trailing).is_err());
    let mut bad = encoded.clone();
    bad[20..36].fill(0);
    assert!(quotaLedger::decode(&bad).is_err());
    let mut bad = encoded.clone();
    bad[12..20].fill(0);
    assert!(quotaLedger::decode(&bad).is_err());
    let mut bad = encoded.clone();
    bad[68..76].copy_from_slice(&101u64.to_be_bytes());
    assert!(quotaLedger::decode(&bad).is_err());
    let rows = (1..=256)
        .map(|port| {
            let mut q = quotas()[0].clone();
            q.endpoint.port = port;
            q
        })
        .collect::<Vec<_>>();
    let max = quotaLedger::new([1; 16], 1, &rows).unwrap();
    assert_eq!(max.encode().len(), 9256);
    assert_eq!(quotaLedger::decode(&max.encode()).unwrap(), max);
    let mut rows = rows;
    rows.push(quotas()[1].clone());
    assert!(quotaLedger::new([1; 16], 1, &rows).is_err());
}
#[cfg(feature = "policySeal")]
#[test]
fn authenticatedLedgerRejectsTamperingAndWrongAuthority() {
    let (ledger, _) = quotaLedger::new([9; 16], 1, &quotas())
        .unwrap()
        .reserve(0, 50)
        .unwrap();
    let key = [42; 32];
    let binding = b"ledger/host/scope";
    let encrypted = ledger.seal(&key, binding).unwrap();
    assert_eq!(encrypted.len(), 145);
    assert_eq!(&encrypted[..4], b"UNFW");
    assert_eq!(
        quotaLedger::openSealed(&encrypted, &key, binding).unwrap(),
        ledger
    );
    assert_ne!(encrypted, ledger.seal(&key, binding).unwrap());
    for offset in 0..encrypted.len() {
        let mut bad = encrypted.clone();
        bad[offset] ^= 1;
        assert!(quotaLedger::openSealed(&bad, &key, binding).is_err());
    }
    for length in 0..encrypted.len() {
        assert!(quotaLedger::openSealed(&encrypted[..length], &key, binding).is_err());
    }
    assert!(quotaLedger::openSealed(&encrypted, &[41; 32], binding).is_err());
    assert!(quotaLedger::openSealed(&encrypted, &key, b"other").is_err());
    assert!(ledger.seal(&key, b"").is_err());
    assert!(ledger.seal(&key, &vec![0; 4097]).is_err());
    let empty = quotaLedger::new([1; 16], 1, &[])
        .unwrap()
        .seal(&key, binding)
        .unwrap();
    assert_eq!(empty.len(), 73);
}
