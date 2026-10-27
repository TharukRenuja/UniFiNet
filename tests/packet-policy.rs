#![cfg(feature = "packetQuota")]
#![allow(non_snake_case)]
use unifinet::{
    control::{
        firewall::{endpointBlock, endpointQuota},
        packetPolicy::packetQuotaUpdate,
    },
    system::socketProtocol,
};
fn rule(address: &str, port: u16) -> endpointQuota {
    endpointQuota {
        endpoint: endpointBlock {
            address: address.parse().unwrap(),
            port,
            protocol: socketProtocol::udp,
        },
        budgetBytes: 123456789,
    }
}
#[test]
fn roundtripAndImmutablePublication() {
    let mut rows = vec![rule("192.0.2.55", 53), rule("2001:db8::55", 443)];
    rows[1].endpoint.protocol = socketProtocol::tcp;
    let update = packetQuotaUpdate::publish(u64::MAX, &rows).unwrap();
    assert_eq!(update.rules(), Some(rows.as_slice()));
    rows[0].budgetBytes = 1;
    assert_eq!(update.rules().unwrap()[0].budgetBytes, 123456789);
    for item in [
        update.clone(),
        packetQuotaUpdate::publish(1, &[]).unwrap(),
        packetQuotaUpdate::revoke(1).unwrap(),
    ] {
        assert_eq!(packetQuotaUpdate::decode(&item.encode()).unwrap(), item);
    }
    assert_ne!(
        packetQuotaUpdate::publish(1, &[]).unwrap(),
        packetQuotaUpdate::revoke(1).unwrap()
    );
    assert_eq!(update.revision(), u64::MAX);
    let debug = format!("{update:?}");
    for sensitive in ["192.0.2.55", "2001:db8", "123456789", "budgetBytes"] {
        assert!(!debug.contains(sensitive));
    }
}
#[test]
fn validatesBoundsAndDuplicates() {
    let rows = (1..=256)
        .map(|port| rule("127.0.0.1", port))
        .collect::<Vec<_>>();
    let update = packetQuotaUpdate::publish(1, &rows).unwrap();
    assert_eq!(update.encode().len(), 7188);
    assert_eq!(packetQuotaUpdate::decode(&update.encode()).unwrap(), update);
    assert!(packetQuotaUpdate::publish(0, &[]).is_err());
    assert!(packetQuotaUpdate::revoke(0).is_err());
    assert!(packetQuotaUpdate::publish(1, &vec![rows[0].clone(); 257]).is_err());
    assert!(packetQuotaUpdate::publish(1, &[rows[0].clone(), rows[0].clone()]).is_err());
    for (port, budgetBytes) in [(0, 1), (1, 0), (1, i64::MAX as u64 + 1)] {
        let mut row = rule("127.0.0.1", port);
        row.budgetBytes = budgetBytes;
        assert!(packetQuotaUpdate::publish(1, &[row]).is_err());
    }
    let mut max = rule("::1", 1);
    max.budgetBytes = i64::MAX as u64;
    assert!(packetQuotaUpdate::publish(1, &[max]).is_ok());
}
#[test]
fn rejectsMalformedInstructions() {
    let bytes = packetQuotaUpdate::publish(1, &[rule("192.0.2.55", 53)])
        .unwrap()
        .encode();
    for length in 0..bytes.len() {
        assert!(
            packetQuotaUpdate::decode(&bytes[..length]).is_err(),
            "length{length}"
        );
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(packetQuotaUpdate::decode(&trailing).is_err());
    for (index, value) in [
        (0, b'Q'),
        (4, 2),
        (5, 2),
        (5, 1),
        (6, 1),
        (7, 1),
        (8, 1),
        (9, 2),
        (10, 1),
        (11, 1),
        (19, 0),
        (20, 5),
        (21, 1),
        (23, 0),
        (28, 1),
        (40, 128),
    ] {
        let mut bad = bytes.clone();
        bad[index] = value;
        assert!(packetQuotaUpdate::decode(&bad).is_err(), "index{index}");
    }
    let mut zeroBudget = bytes.clone();
    zeroBudget[40..48].fill(0);
    assert!(packetQuotaUpdate::decode(&zeroBudget).is_err());
    let mut duplicate = bytes.clone();
    duplicate[8..10].copy_from_slice(&2u16.to_be_bytes());
    duplicate.extend_from_slice(&bytes[20..]);
    assert!(packetQuotaUpdate::decode(&duplicate).is_err());
    let mut wrongMagic = bytes.clone();
    wrongMagic[..4].copy_from_slice(b"UNFQ");
    assert!(packetQuotaUpdate::decode(&wrongMagic).is_err());
    let mut revocation = packetQuotaUpdate::revoke(1).unwrap().encode();
    revocation[19] = 0;
    assert!(packetQuotaUpdate::decode(&revocation).is_err());
}
