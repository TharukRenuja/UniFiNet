#![cfg(feature = "firewall")]
#![allow(non_snake_case)]
use std::io;
use unifinet::{
    control::{
        firewall::{endpointBlock, quotaUsage},
        quotaRecord::{quotaCheckpoint, quotaContinuity},
    },
    system::socketProtocol,
};
fn row(address: &str, port: u16, usedBytes: u64) -> quotaUsage {
    quotaUsage {
        endpoint: endpointBlock {
            address: address.parse().unwrap(),
            port,
            protocol: socketProtocol::udp,
        },
        budgetBytes: 100,
        usedBytes,
    }
}
#[test]
fn roundtripPreservesFamiliesProtocolsAndOvershoot() {
    let mut tcp = row("2001:db8::1234", 443, u64::MAX);
    tcp.endpoint.protocol = socketProtocol::tcp;
    let rows = [row("192.0.2.1", 53, 12), tcp];
    let checkpoint = quotaCheckpoint::new(u64::MAX, &rows, quotaContinuity::continuous).unwrap();
    assert_eq!(checkpoint.revision(), u64::MAX);
    assert_eq!(checkpoint.rows(), rows);
    assert_eq!(checkpoint.continuity(), quotaContinuity::continuous);
    assert_eq!(checkpoint.remainingAllowance(0).unwrap(), Some(88));
    assert_eq!(checkpoint.remainingAllowance(1).unwrap(), Some(0));
    assert_eq!(
        quotaCheckpoint::decode(&checkpoint.encode()).unwrap(),
        checkpoint
    );
    let debug = format!("{checkpoint:?}");
    for sensitive in ["192.0.2.1", "2001:db8", "usedBytes", "budgetBytes"] {
        assert!(!debug.contains(sensitive));
    }
}
#[test]
fn gapNeverInventsRemainingBudget() {
    for used in [0, 99, 100, 101, u64::MAX] {
        let checkpoint =
            quotaCheckpoint::new(1, &[row("127.0.0.1", 1, used)], quotaContinuity::gap).unwrap();
        assert_eq!(checkpoint.remainingAllowance(0).unwrap(), None);
        assert_eq!(
            checkpoint.remainingAllowance(1).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            quotaCheckpoint::decode(&checkpoint.encode()).unwrap(),
            checkpoint
        );
    }
    for used in [100, 101, u64::MAX] {
        let checkpoint =
            quotaCheckpoint::new(1, &[row("127.0.0.1", 1, used)], quotaContinuity::continuous)
                .unwrap();
        assert_eq!(checkpoint.remainingAllowance(0).unwrap(), Some(0));
    }
}
#[test]
fn boundsAndSelectorsAreValidated() {
    let rows = (1..=256)
        .map(|port| row("127.0.0.1", port, u64::from(port)))
        .collect::<Vec<_>>();
    let checkpoint = quotaCheckpoint::new(1, &rows, quotaContinuity::continuous).unwrap();
    assert_eq!(checkpoint.encode().len(), 9236);
    assert_eq!(
        quotaCheckpoint::decode(&checkpoint.encode()).unwrap(),
        checkpoint
    );
    let empty = quotaCheckpoint::new(1, &[], quotaContinuity::gap).unwrap();
    assert_eq!(empty.encode().len(), 20);
    assert_eq!(quotaCheckpoint::decode(&empty.encode()).unwrap(), empty);
    assert!(quotaCheckpoint::new(0, &[], quotaContinuity::continuous).is_err());
    assert!(
        quotaCheckpoint::new(1, &vec![rows[0].clone(); 257], quotaContinuity::continuous).is_err()
    );
    assert!(
        quotaCheckpoint::new(
            1,
            &[rows[0].clone(), rows[0].clone()],
            quotaContinuity::continuous
        )
        .is_err()
    );
    for (port, budget) in [(0, 1), (1, 0), (1, i64::MAX as u64 + 1)] {
        let mut invalid = row("127.0.0.1", port, 0);
        invalid.budgetBytes = budget;
        assert!(quotaCheckpoint::new(1, &[invalid], quotaContinuity::continuous).is_err());
    }
}
#[test]
fn strictRecordRejectsMalformedFieldsAndTruncation() {
    let checkpoint =
        quotaCheckpoint::new(1, &[row("192.0.2.1", 53, 0)], quotaContinuity::continuous).unwrap();
    let bytes = checkpoint.encode();
    for length in 0..bytes.len() {
        assert!(
            quotaCheckpoint::decode(&bytes[..length]).is_err(),
            "length{length}"
        );
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(quotaCheckpoint::decode(&trailing).is_err());
    for (index, value) in [
        (0, b'X'),
        (5, 2),
        (6, 1),
        (7, 1),
        (10, 1),
        (11, 1),
        (20, 5),
        (21, 1),
        (28, 1),
    ] {
        let mut corrupt = bytes.clone();
        corrupt[index] = value;
        assert!(quotaCheckpoint::decode(&corrupt).is_err(), "index{index}");
    }
    let mut future = bytes.clone();
    future[4] = 2;
    assert_eq!(
        quotaCheckpoint::decode(&future).unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
    for range in [8..10, 12..20, 22..24, 40..48] {
        let mut corrupt = bytes.clone();
        corrupt[range].fill(0);
        assert!(quotaCheckpoint::decode(&corrupt).is_err());
    }
    let mut overCount = bytes.clone();
    overCount[8..10].copy_from_slice(&257u16.to_be_bytes());
    assert!(quotaCheckpoint::decode(&overCount).is_err());
    let mut duplicate = bytes.clone();
    duplicate[8..10].copy_from_slice(&2u16.to_be_bytes());
    duplicate.extend_from_slice(&bytes[20..]);
    assert!(quotaCheckpoint::decode(&duplicate).is_err());
    assert!(quotaCheckpoint::decode(&vec![0; 9237]).is_err());
}
