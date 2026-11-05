#![cfg(feature = "packetQuota")]
#![allow(non_snake_case)]
use etherparse::PacketBuilder;
use std::{io, sync::Arc, thread};
use unifinet::{
    control::{
        firewall::{endpointBlock, endpointQuota},
        flows::flowDirection,
        packetQuota::{
            packetQuotaDecision::{allow, drop},
            packetQuotaState,
        },
    },
    system::socketProtocol,
};
fn packet(ipv6: bool, tcp: bool) -> Vec<u8> {
    let mut bytes = Vec::new();
    let builder = if ipv6 {
        PacketBuilder::ipv6([1; 16], [2; 16], 64)
    } else {
        PacketBuilder::ipv4([1; 4], [2; 4], 64)
    };
    if tcp {
        builder
            .tcp(1234, 443, 0, 1024)
            .write(&mut bytes, b"data")
            .unwrap();
    } else {
        builder.udp(1234, 443).write(&mut bytes, b"data").unwrap();
    }
    bytes
}
fn rule(ipv6: bool, tcp: bool, budgetBytes: u64) -> endpointQuota {
    endpointQuota {
        endpoint: endpointBlock {
            address: if ipv6 {
                "202:202:202:202:202:202:202:202"
            } else {
                "2.2.2.2"
            }
            .parse()
            .unwrap(),
            port: 443,
            protocol: if tcp {
                socketProtocol::tcp
            } else {
                socketProtocol::udp
            },
        },
        budgetBytes,
    }
}
#[test]
fn exactBoundaryFamiliesProtocolsAndDirections() {
    for ipv6 in [false, true] {
        for tcp in [false, true] {
            let bytes = packet(ipv6, tcp);
            let state = packetQuotaState::new();
            assert_eq!(state.decide(Some(flowDirection::outbound), &bytes), drop);
            state
                .publish(1, &[rule(ipv6, tcp, bytes.len() as u64)])
                .unwrap();
            assert_eq!(state.decide(None, &bytes), drop);
            assert_eq!(state.decide(Some(flowDirection::inbound), &bytes), allow);
            assert_eq!(state.usage().unwrap()[0].usedBytes, 0);
            assert_eq!(state.decide(Some(flowDirection::outbound), &bytes), allow);
            assert_eq!(state.decide(Some(flowDirection::outbound), &bytes), drop);
            assert_eq!(state.usage().unwrap()[0].usedBytes, bytes.len() as u64);
        }
    }
}
#[test]
fn revisionsStopAndValidationNeverRefreshAllowance() {
    let bytes = packet(false, false);
    let state = packetQuotaState::new();
    let rule = rule(false, false, bytes.len() as u64);
    state.publish(4, std::slice::from_ref(&rule)).unwrap();
    assert_eq!(state.decide(Some(flowDirection::outbound), &bytes), allow);
    for revision in [0, 3, 4] {
        assert!(
            state
                .publish(revision, std::slice::from_ref(&rule))
                .is_err()
        );
    }
    assert!(state.publish(5, &[rule.clone(), rule.clone()]).is_err());
    assert_eq!(state.decide(Some(flowDirection::outbound), &bytes), drop);
    state.stop().unwrap();
    assert_eq!(state.revision().unwrap(), 4);
    assert!(!state.isActive());
    assert_eq!(
        state.usage().unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    assert!(state.publish(4, std::slice::from_ref(&rule)).is_err());
    assert_eq!(state.decide(Some(flowDirection::inbound), &bytes), drop);
    state.publish(5, &[rule]).unwrap();
    assert!(state.isActive());
    assert_eq!(state.decide(Some(flowDirection::outbound), &bytes), allow);
    state.publish(u64::MAX, &[]).unwrap();
    assert_eq!(state.decide(Some(flowDirection::outbound), &bytes), allow);
    state.stop().unwrap();
    assert!(state.publish(u64::MAX, &[]).is_err());
}
#[test]
fn malformedFragmentsAndTrailingBytesCannotBypass() {
    for ipv6 in [false, true] {
        let bytes = packet(ipv6, false);
        let state = packetQuotaState::new();
        state.publish(1, &[rule(ipv6, false, 1)]).unwrap();
        for length in 0..bytes.len() {
            assert_eq!(
                state.decide(Some(flowDirection::outbound), &bytes[..length]),
                drop
            );
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(state.decide(Some(flowDirection::outbound), &trailing), drop);
        for udpLength in [0u16, 7, u16::MAX] {
            let mut bad = bytes.clone();
            let offset = if ipv6 { 40 } else { 20 };
            bad[offset + 4..offset + 6].copy_from_slice(&udpLength.to_be_bytes());
            assert_eq!(state.decide(Some(flowDirection::outbound), &bad), drop);
        }
        if !ipv6 {
            let mut fragment = bytes.clone();
            fragment[6] = 0x20;
            for direction in [flowDirection::inbound, flowDirection::outbound] {
                assert_eq!(state.decide(Some(direction), &fragment), drop);
            }
        }
        assert_eq!(state.usage().unwrap()[0].usedBytes, 0);
        let other = packet(!ipv6, false);
        assert_eq!(state.decide(Some(flowDirection::outbound), &other), allow);
    }
}
#[test]
fn concurrentCallbacksCannotOverdraw() {
    let bytes = Arc::new(packet(false, false));
    let state = Arc::new(packetQuotaState::new());
    state
        .publish(1, &[rule(false, false, bytes.len() as u64 * 25)])
        .unwrap();
    let workers: Vec<_> = (0..8)
        .map(|_| {
            let state = state.clone();
            let bytes = bytes.clone();
            thread::spawn(move || {
                (0..20)
                    .filter(|_| state.decide(Some(flowDirection::outbound), &bytes) == allow)
                    .count()
            })
        })
        .collect();
    assert_eq!(
        workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .sum::<usize>(),
        25
    );
    assert_eq!(state.usage().unwrap()[0].usedBytes, bytes.len() as u64 * 25);
}

#[test]
fn revocationRetainsRevisionBarrier() {
    let state = packetQuotaState::new();
    let bytes = packet(false, false);
    state.publish(2, &[rule(false, false, 100)]).unwrap();
    for revision in [0, 1] {
        assert!(state.revoke(revision).is_err());
    }
    assert!(state.isActive());
    state.revoke(2).unwrap();
    state.revoke(2).unwrap();
    state.revoke(7).unwrap();
    assert_eq!(state.revision().unwrap(), 7);
    assert_eq!(state.decide(Some(flowDirection::outbound), &bytes), drop);
    assert!(state.publish(7, &[]).is_err());
    state.publish(8, &[]).unwrap();
    assert_eq!(state.decide(Some(flowDirection::outbound), &bytes), allow);
}

#[test]
fn supportedExtensionsChargedAndUnknownProtocolsDropped() {
    let mut bytes = packet(true, false);
    let length = u16::from_be_bytes([bytes[4], bytes[5]]) + 8;
    bytes[4..6].copy_from_slice(&length.to_be_bytes());
    bytes[6] = 0;
    bytes.splice(40..40, [17, 0, 0, 0, 0, 0, 0, 0]);
    let state = packetQuotaState::new();
    state
        .publish(1, &[rule(true, false, bytes.len() as u64)])
        .unwrap();
    assert_eq!(state.decide(Some(flowDirection::outbound), &bytes), allow);
    assert_eq!(state.usage().unwrap()[0].usedBytes, bytes.len() as u64);
    let mut fragment = bytes.clone();
    fragment[6] = 44;
    fragment[43] = 1;
    for direction in [flowDirection::inbound, flowDirection::outbound] {
        assert_eq!(state.decide(Some(direction), &fragment), drop);
    }
    let mut unknown = packet(true, false);
    unknown[6] = 253;
    assert_eq!(state.decide(Some(flowDirection::outbound), &unknown), drop);
    for ipv6 in [false, true] {
        let mut icmp = Vec::new();
        if ipv6 {
            PacketBuilder::ipv6([1; 16], [2; 16], 64)
                .icmpv6_echo_request(1, 2)
                .write(&mut icmp, b"ping")
                .unwrap();
        } else {
            PacketBuilder::ipv4([1; 4], [2; 4], 64)
                .icmpv4_echo_request(1, 2)
                .write(&mut icmp, b"ping")
                .unwrap();
        }
        assert_eq!(state.decide(Some(flowDirection::outbound), &icmp), allow);
    }
}

#[test]
fn boundedPublicationAndLargeBudgetStayExact() {
    let state = packetQuotaState::new();
    let rows: Vec<_> = (1..=256)
        .map(|port| {
            let mut row = rule(false, false, i64::MAX as u64);
            row.endpoint.port = port;
            row
        })
        .collect();
    state.publish(1, &rows).unwrap();
    assert_eq!(state.usage().unwrap().len(), 256);
    let mut tooMany = rows.clone();
    let mut extra = rule(false, false, 1);
    extra.endpoint.port = 257;
    tooMany.push(extra);
    assert!(state.publish(2, &tooMany).is_err());
    for budget in [0, i64::MAX as u64 + 1, u64::MAX] {
        assert!(state.publish(2, &[rule(false, false, budget)]).is_err());
    }
    assert_eq!(state.revision().unwrap(), 1);
    state
        .publish(2, &[rule(false, false, i64::MAX as u64)])
        .unwrap();
    let bytes = packet(false, false);
    assert_eq!(state.decide(Some(flowDirection::outbound), &bytes), allow);
    assert_eq!(state.usage().unwrap()[0].usedBytes, bytes.len() as u64);
}

#[test]
fn ledgerLeasesKeepZeroSelectorsAndPinnedAuthority() {
    use unifinet::control::quotaLedger::quotaLedger;
    let bytes = packet(false, false);
    let quotas = [rule(false, false, 100), rule(true, false, 100)];
    let ledger = quotaLedger::new([1; 16], 1, &quotas).unwrap();
    let (_, lease) = ledger.reserve(0, bytes.len() as u64).unwrap();
    let state = packetQuotaState::forLedger([1; 16], 1).unwrap();
    assert_eq!(state.decide(Some(flowDirection::outbound), &bytes), drop);
    state.publishLease(&lease).unwrap();
    assert_eq!(
        state.decide(Some(flowDirection::outbound), &packet(true, false)),
        drop
    );
    assert_eq!(state.decide(Some(flowDirection::outbound), &bytes), allow);
    assert_eq!(state.decide(Some(flowDirection::outbound), &bytes), drop);
    assert!(state.publishLease(&lease).is_err());
    assert!(state.publish(3, &quotas).is_err());
    let (_, foreign) = quotaLedger::new([2; 16], 9, &quotas)
        .unwrap()
        .reserve(0, 1)
        .unwrap();
    assert!(state.publishLease(&foreign).is_err());
    state.stop().unwrap();
    assert!(state.publishLease(&lease).is_err());
    let restarted = packetQuotaState::forLedger([1; 16], 2).unwrap();
    assert!(restarted.publishLease(&lease).is_err());
    assert!(packetQuotaState::new().publishLease(&lease).is_err());
    assert!(packetQuotaState::forLedger([0; 16], 1).is_err());
    assert!(packetQuotaState::forLedger([1; 16], 0).is_err());
}

#[test]
fn trustedLedgerReceiverPinsScopeRetirementAndCumulativeAllowance() {
    use unifinet::control::quotaLedger::quotaLedger;
    let quotas = [rule(false, false, 100)];
    let initial = quotaLedger::new([1; 16], 1, &quotas).unwrap();
    let receiver = packetQuotaState::fromLedger(&initial).unwrap();
    let (booked, first) = initial.reserve(0, 60).unwrap();
    receiver.publishLease(&first).unwrap();
    let (_, second) = booked.reserve(0, 40).unwrap();
    assert!(receiver.publishLease(&second).is_err());
    receiver.stop().unwrap();
    assert!(receiver.publishLease(&first).is_err());
    receiver.publishLease(&second).unwrap();
    receiver.revoke(second.revision()).unwrap();
    let (_, over) = quotaLedger::new([1; 16], 3, &quotas)
        .unwrap()
        .reserve(0, 1)
        .unwrap();
    assert!(receiver.publishLease(&over).is_err());
    let restarted = packetQuotaState::fromLedger(&booked).unwrap();
    let (_, tooMuch) = quotaLedger::new([1; 16], 2, &quotas)
        .unwrap()
        .reserve(0, 41)
        .unwrap();
    assert!(restarted.publishLease(&tooMuch).is_err());
    let (_, foreign) = quotaLedger::new([1; 16], 2, &[rule(true, false, 100)])
        .unwrap()
        .reserve(0, 1)
        .unwrap();
    assert!(restarted.publishLease(&foreign).is_err());
    restarted.publishLease(&second).unwrap();
}
