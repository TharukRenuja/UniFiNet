#![cfg(feature = "firewall")]
#![allow(non_snake_case)]
use std::net::SocketAddr;
use unifinet::{
    control::{
        firewall::subnetBlock,
        flows::{flowDecision, flowDirection, flowPolicy, flowPolicyState},
    },
    system::socketProtocol,
};
fn rule(network: &str, prefixLength: u8) -> subnetBlock {
    subnetBlock {
        network: network.parse().unwrap(),
        prefixLength,
        port: 443,
        protocol: socketProtocol::tcp,
    }
}
fn decision(policy: &flowPolicy, address: &str) -> flowDecision {
    let result = policy.evaluate(
        Some(flowDirection::outbound),
        Some(address.parse().unwrap()),
        Some(socketProtocol::tcp),
    );
    assert_eq!(result.revision, 7);
    result.decision
}
#[test]
fn prefixBoundariesAndFamiliesRemainExact() {
    for (network, prefix, inside, outside) in [
        ("192.0.2.0", 24, "192.0.2.255:443", "192.0.3.0:443"),
        ("192.0.2.0", 25, "192.0.2.127:443", "192.0.2.128:443"),
        ("192.0.2.1", 32, "192.0.2.1:443", "192.0.2.2:443"),
        (
            "2001:db8:1::",
            64,
            "[2001:db8:1::ffff]:443",
            "[2001:db8:2::]:443",
        ),
        ("2001:db8::1", 128, "[2001:db8::1]:443", "[2001:db8::2]:443"),
    ] {
        let policy = flowPolicy::new(7, &[rule(network, prefix)]).unwrap();
        assert_eq!(
            decision(&policy, inside),
            flowDecision::block { ruleIndex: 0 }
        );
        assert_eq!(decision(&policy, outside), flowDecision::allow);
    }
    let v4 = flowPolicy::new(7, &[rule("0.0.0.0", 0)]).unwrap();
    assert_eq!(
        decision(&v4, "192.0.2.1:443"),
        flowDecision::block { ruleIndex: 0 }
    );
    assert_eq!(decision(&v4, "[::ffff:192.0.2.1]:443"), flowDecision::allow);
    let v6 = flowPolicy::new(7, &[rule("::", 0)]).unwrap();
    assert_eq!(
        decision(&v6, "[2001:db8::1]:443"),
        flowDecision::block { ruleIndex: 0 }
    );
    assert_eq!(decision(&v6, "192.0.2.1:443"), flowDecision::allow);
}
#[test]
fn missingEvidenceAndUnrelatedFlowsAreNotConflated() {
    let policy = flowPolicy::new(7, &[rule("192.0.2.0", 24)]).unwrap();
    let address: SocketAddr = "192.0.2.1:443".parse().unwrap();
    for (direction, destination, protocol) in [
        (None, Some(address), Some(socketProtocol::tcp)),
        (
            Some(flowDirection::outbound),
            None,
            Some(socketProtocol::tcp),
        ),
        (Some(flowDirection::outbound), Some(address), None),
        (
            Some(flowDirection::outbound),
            Some("192.0.2.1:0".parse().unwrap()),
            Some(socketProtocol::tcp),
        ),
        (
            Some(flowDirection::outbound),
            Some("0.0.0.0:443".parse().unwrap()),
            Some(socketProtocol::tcp),
        ),
    ] {
        assert_eq!(
            policy.evaluate(direction, destination, protocol).decision,
            flowDecision::insufficientEvidence
        );
    }
    assert_eq!(
        policy
            .evaluate(
                Some(flowDirection::inbound),
                Some(address),
                Some(socketProtocol::tcp)
            )
            .decision,
        flowDecision::outOfScope
    );
    assert_eq!(
        policy
            .evaluate(
                Some(flowDirection::outbound),
                Some(address),
                Some(socketProtocol::udp)
            )
            .decision,
        flowDecision::allow
    );
    assert_eq!(decision(&policy, "192.0.2.1:80"), flowDecision::allow);
}
#[test]
fn immutableSnapshotsRetainRevisionAndRejectInvalidReplacements() {
    fn shared<T: Send + Sync>() {}
    shared::<flowPolicy>();
    let rules = [rule("192.0.2.1", 32), rule("192.0.2.0", 24)];
    let previous = flowPolicy::new(7, &rules).unwrap();
    assert_eq!(
        decision(&previous, "192.0.2.1:443"),
        flowDecision::block { ruleIndex: 0 }
    );
    let empty = flowPolicy::new(8, &[]).unwrap();
    let next = empty.evaluate(
        Some(flowDirection::outbound),
        Some("192.0.2.1:443".parse().unwrap()),
        Some(socketProtocol::tcp),
    );
    assert_eq!(next.revision, 8);
    assert_eq!(next.decision, flowDecision::allow);
    assert!(flowPolicy::new(0, &[]).is_err());
    for invalid in [
        rule("192.0.2.1", 24),
        rule("192.0.2.0", 33),
        rule("2001:db8::", 129),
    ] {
        assert!(flowPolicy::new(8, &[invalid]).is_err());
    }
    assert!(flowPolicy::new(8, &vec![rules[0].clone(); 257]).is_err());
    assert!(
        flowPolicy::new(
            8,
            &[subnetBlock {
                port: 0,
                ..rules[0].clone()
            }]
        )
        .is_err()
    );
    assert_eq!(
        decision(&previous, "192.0.2.1:443"),
        flowDecision::block { ruleIndex: 0 }
    );
}

#[test]
fn partialIpv6PrefixDoesNotWidenToWholeSegment() {
    let policy = flowPolicy::new(7, &[rule("2001:db8::", 33)]).unwrap();
    assert_eq!(
        decision(&policy, "[2001:db8:7fff::]:443"),
        flowDecision::block { ruleIndex: 0 }
    );
    assert_eq!(
        decision(&policy, "[2001:db8:8000::]:443"),
        flowDecision::allow
    );
}

#[test]
fn publicationAndRevocationRejectStaleUpdatesWithoutImplicitAllow() {
    let mut state = flowPolicyState::default();
    assert_eq!(state.revision(), 0);
    assert!(state.snapshot().is_none());
    assert!(state.revoke(0).is_err());
    state
        .publish(flowPolicy::new(7, &[rule("192.0.2.0", 24)]).unwrap())
        .unwrap();
    assert_eq!(
        decision(state.snapshot().unwrap(), "192.0.2.1:443"),
        flowDecision::block { ruleIndex: 0 }
    );
    assert!(state.publish(flowPolicy::new(7, &[]).unwrap()).is_err());
    assert!(state.revoke(6).is_err());
    assert_eq!(state.revision(), 7);
    assert_eq!(
        decision(state.snapshot().unwrap(), "192.0.2.1:443"),
        flowDecision::block { ruleIndex: 0 }
    );
    state.revoke(7).unwrap();
    state.revoke(7).unwrap();
    assert_eq!(state.revision(), 7);
    assert!(state.snapshot().is_none());
    assert!(state.publish(flowPolicy::new(7, &[]).unwrap()).is_err());
    state.publish(flowPolicy::new(8, &[]).unwrap()).unwrap();
    let result = state.snapshot().unwrap().evaluate(
        Some(flowDirection::outbound),
        Some("192.0.2.1:443".parse().unwrap()),
        Some(socketProtocol::tcp),
    );
    assert_eq!(result.revision, 8);
    assert_eq!(result.decision, flowDecision::allow);
    assert!(state.revoke(7).is_err());
    assert!(state.snapshot().is_some());
}
#[test]
fn revocationWatermarkBlocksDelayedPublicationAndSurvivesRevisionExhaustion() {
    let mut state = flowPolicyState::default();
    let delayed = flowPolicy::new(10, &[]).unwrap();
    state.revoke(10).unwrap();
    assert!(state.publish(delayed).is_err());
    assert!(state.snapshot().is_none());
    state
        .publish(flowPolicy::new(u64::MAX, &[]).unwrap())
        .unwrap();
    state.revoke(u64::MAX).unwrap();
    assert_eq!(state.revision(), u64::MAX);
    assert!(state.snapshot().is_none());
    assert!(
        state
            .publish(flowPolicy::new(u64::MAX, &[]).unwrap())
            .is_err()
    );
    state.revoke(u64::MAX).unwrap();
}

#[test]
fn restartRestoresTrustedWatermarkWithoutRestoringPolicy() {
    let mut before = flowPolicyState::default();
    before.publish(flowPolicy::new(41, &[]).unwrap()).unwrap();
    let trustedRevision = before.revision();
    drop(before);
    let mut recovered = flowPolicyState::default();
    recovered.revoke(trustedRevision).unwrap();
    assert!(recovered.snapshot().is_none());
    for revision in [1, 40, 41] {
        assert!(
            recovered
                .publish(flowPolicy::new(revision, &[]).unwrap())
                .is_err()
        );
        assert_eq!(recovered.revision(), trustedRevision);
        assert!(recovered.snapshot().is_none());
    }
    recovered
        .publish(flowPolicy::new(42, &[]).unwrap())
        .unwrap();
    assert_eq!(recovered.revision(), 42);
    assert!(recovered.snapshot().is_some());
}

#[test]
fn portablePolicyRecordsRoundTripAndRejectMalformedInput() {
    let policy = flowPolicy::new(7, &[rule("192.0.2.0", 24), rule("2001:db8::", 32)]).unwrap();
    let bytes = policy.encode();
    assert_eq!(bytes.len(), 60);
    assert_eq!(flowPolicy::decode(&bytes).unwrap().encode(), bytes);
    assert_eq!(
        decision(&flowPolicy::decode(&bytes).unwrap(), "192.0.2.1:443"),
        flowDecision::block { ruleIndex: 0 }
    );
    for end in 0..bytes.len() {
        assert!(flowPolicy::decode(&bytes[..end]).is_err());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(flowPolicy::decode(&trailing).is_err());
    for (offset, value) in [
        (0, 0),
        (4, 2),
        (5, 1),
        (6, 255),
        (16, 5),
        (17, 33),
        (18, 0),
        (19, 1),
        (25, 1),
        (26, 1),
    ] {
        let mut malformed = bytes.clone();
        malformed[offset] = value;
        assert!(flowPolicy::decode(&malformed).is_err(), "offset {offset}");
    }
    let mut zeroPort = bytes.clone();
    zeroPort[20..22].fill(0);
    assert!(flowPolicy::decode(&zeroPort).is_err());
    let mut zero = bytes;
    zero[8..16].fill(0);
    assert!(flowPolicy::decode(&zero).is_err());
    for revision in [1, u64::MAX] {
        for count in [0, 256] {
            let policy = flowPolicy::new(revision, &vec![rule("::", 0); count]).unwrap();
            let bytes = policy.encode();
            assert_eq!(bytes.len(), 16 + count * 22);
            assert_eq!(flowPolicy::decode(&bytes).unwrap().encode(), bytes);
        }
    }
    assert!(flowPolicy::decode(&vec![0; 5649]).is_err());
}
#[test]
fn updateCheckpointsPreserveRevocationAndRejectReplay() {
    use unifinet::control::flows::flowPolicyUpdate;
    let mut state = flowPolicyState::default();
    assert!(state.checkpoint().is_none());
    state
        .apply(flowPolicyUpdate::publish {
            policy: flowPolicy::new(7, &[rule("192.0.2.0", 24)]).unwrap(),
        })
        .unwrap();
    let bytes = state.checkpoint().unwrap().encode().unwrap();
    let update = flowPolicyUpdate::decode(&bytes).unwrap();
    assert_eq!(update.revision(), 7);
    let mut restored = flowPolicyState::default();
    restored.apply(update).unwrap();
    assert_eq!(
        decision(restored.snapshot().unwrap(), "192.0.2.1:443"),
        flowDecision::block { ruleIndex: 0 }
    );
    restored
        .apply(flowPolicyUpdate::revoke { revision: 7 })
        .unwrap();
    let revoked = restored.checkpoint().unwrap().encode().unwrap();
    assert_eq!(revoked.len(), 16);
    let mut recovered = flowPolicyState::default();
    recovered
        .apply(flowPolicyUpdate::decode(&revoked).unwrap())
        .unwrap();
    assert!(recovered.snapshot().is_none());
    assert!(
        recovered
            .apply(flowPolicyUpdate::decode(&bytes).unwrap())
            .is_err()
    );
    assert_eq!(recovered.revision(), 7);
    assert!(recovered.snapshot().is_none());
    assert!(flowPolicyUpdate::revoke { revision: 0 }.encode().is_err());
    for end in 0..bytes.len() {
        assert!(flowPolicyUpdate::decode(&bytes[..end]).is_err());
    }
    for (offset, value) in [(0, 0), (4, 2), (5, 3), (6, 255)] {
        let mut invalid = bytes.clone();
        invalid[offset] = value;
        assert!(flowPolicyUpdate::decode(&invalid).is_err());
    }
    let mut revocationWithRules = bytes.clone();
    revocationWithRules[5] = 2;
    assert!(flowPolicyUpdate::decode(&revocationWithRules).is_err());
    let mut malformed = revoked;
    malformed[6..8].copy_from_slice(&1u16.to_be_bytes());
    assert!(flowPolicyUpdate::decode(&malformed).is_err());
}

#[test]
fn explicitInboundUsesRemotePrefixAndLocalServicePort() {
    for (network, prefix, remote, local, outside) in [
        (
            "192.0.2.0",
            24,
            "192.0.2.5",
            "198.51.100.1:443",
            "192.0.3.1",
        ),
        (
            "2001:db8:1::",
            64,
            "2001:db8:1::5",
            "[2001:db8:2::1]:443",
            "2001:db8:3::1",
        ),
    ] {
        let policy = flowPolicy::new(7, &[rule(network, prefix), rule(network, prefix)]).unwrap();
        let remote = remote.parse().unwrap();
        let local: SocketAddr = local.parse().unwrap();
        let result = policy.evaluateInbound(Some(remote), Some(local), Some(socketProtocol::tcp));
        assert_eq!(result.revision, 7);
        assert_eq!(result.decision, flowDecision::block { ruleIndex: 0 });
        assert_eq!(
            policy
                .evaluateInbound(
                    Some(outside.parse().unwrap()),
                    Some(local),
                    Some(socketProtocol::tcp)
                )
                .decision,
            flowDecision::allow
        );
        assert_eq!(
            policy
                .evaluateInbound(Some(remote), Some(local), Some(socketProtocol::udp))
                .decision,
            flowDecision::allow
        );
        let mut wrongPort = local;
        wrongPort.set_port(80);
        assert_eq!(
            policy
                .evaluateInbound(Some(remote), Some(wrongPort), Some(socketProtocol::tcp))
                .decision,
            flowDecision::allow
        );
        assert_eq!(
            policy
                .evaluate(
                    Some(flowDirection::inbound),
                    Some(local),
                    Some(socketProtocol::tcp)
                )
                .decision,
            flowDecision::outOfScope
        );
        let empty = flowPolicy::new(8, &[]).unwrap();
        assert_eq!(
            empty
                .evaluateInbound(Some(remote), Some(local), Some(socketProtocol::tcp))
                .decision,
            flowDecision::allow
        );
        for (source, endpoint, protocol) in [
            (None, Some(local), Some(socketProtocol::tcp)),
            (Some(remote), None, Some(socketProtocol::tcp)),
            (Some(remote), Some(local), None),
        ] {
            assert_eq!(
                empty.evaluateInbound(source, endpoint, protocol).decision,
                flowDecision::insufficientEvidence
            );
        }
    }
}
#[test]
fn inboundInvalidOrUnknownMetadataCannotAllow() {
    let policy = flowPolicy::new(1, &[]).unwrap();
    for (remote, local) in [
        ("0.0.0.0", "198.51.100.1:443"),
        ("::", "[2001:db8::1]:443"),
        ("224.0.0.1", "198.51.100.1:443"),
        ("ff02::1", "[2001:db8::1]:443"),
        ("192.0.2.1", "0.0.0.0:443"),
        ("2001:db8::1", "[::]:443"),
        ("192.0.2.1", "198.51.100.1:0"),
        ("2001:db8::1", "[2001:db8::2]:0"),
        ("192.0.2.1", "[2001:db8::1]:443"),
        ("2001:db8::1", "198.51.100.1:443"),
        ("::ffff:192.0.2.1", "198.51.100.1:443"),
    ] {
        assert_eq!(
            policy
                .evaluateInbound(
                    Some(remote.parse().unwrap()),
                    Some(local.parse().unwrap()),
                    Some(socketProtocol::tcp)
                )
                .decision,
            flowDecision::insufficientEvidence
        );
    }
}
