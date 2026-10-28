#![cfg(feature = "hostPolicy")]
#![allow(non_snake_case)]
use std::{io::ErrorKind, time::Duration};
use unifinet::control::flows::{flowPolicy, flowPolicyState, flowPolicyUpdate, policyApproval};
fn update(revision: u64) -> flowPolicyUpdate {
    flowPolicyUpdate::publish {
        policy: flowPolicy::new(revision, &[]).unwrap(),
    }
}
#[test]
fn approvalBindsExactCallerScopeOperationAndRevision() {
    for mismatch in 0..5 {
        let authority = policyApproval::new(b"scope").unwrap();
        let mut state = flowPolicyState::default();
        let ticket = authority
            .grant(
                b"nativeUid1000",
                &update(1),
                &state,
                Duration::from_secs(30),
            )
            .unwrap();
        if mismatch == 4 {
            state.revoke(1).unwrap();
        }
        let attempted = if mismatch == 0 {
            update(2)
        } else if mismatch == 1 {
            flowPolicyUpdate::revoke { revision: 1 }
        } else {
            update(1)
        };
        assert!(
            authority
                .applyApproved(
                    &ticket,
                    if mismatch == 2 {
                        b"other"
                    } else {
                        b"nativeUid1000"
                    },
                    if mismatch == 3 { b"other" } else { b"scope" },
                    attempted,
                    &mut state
                )
                .is_err()
        );
        assert!(
            authority
                .applyApproved(&ticket, b"nativeUid1000", b"scope", update(1), &mut state)
                .is_err()
        );
        assert!(state.snapshot().is_none());
    }
}
#[test]
fn successfulPublicationRevocationAndReplay() {
    let authority = policyApproval::new(b"scope").unwrap();
    let mut state = flowPolicyState::default();
    let ticket = authority
        .grant(b"uid", &update(1), &state, Duration::from_secs(30))
        .unwrap();
    authority
        .applyApproved(&ticket, b"uid", b"scope", update(1), &mut state)
        .unwrap();
    assert!(state.snapshot().is_some());
    assert!(
        authority
            .applyApproved(&ticket, b"uid", b"scope", update(1), &mut state)
            .is_err()
    );
    let revoke = flowPolicyUpdate::revoke { revision: 1 };
    let ticket = authority
        .grant(b"uid", &revoke, &state, Duration::from_secs(30))
        .unwrap();
    authority
        .applyApproved(&ticket, b"uid", b"scope", revoke, &mut state)
        .unwrap();
    assert!(state.snapshot().is_none());
    assert_eq!(state.revision(), 1);
    assert!(
        authority
            .grant(b"uid", &update(1), &state, Duration::from_secs(30))
            .is_err()
    );
}
#[test]
fn expirationRevocationAndDistinctAuthority() {
    let authority = policyApproval::new(b"scope").unwrap();
    let other = policyApproval::new(b"scope").unwrap();
    let mut state = flowPolicyState::default();
    let ticket = authority
        .grant(b"uid", &update(1), &state, Duration::from_secs(30))
        .unwrap();
    assert!(
        other
            .applyApproved(&ticket, b"uid", b"scope", update(1), &mut state)
            .is_err()
    );
    authority.revokeAll().unwrap();
    assert!(
        authority
            .applyApproved(&ticket, b"uid", b"scope", update(1), &mut state)
            .is_err()
    );
    let ticket = authority
        .grant(b"uid", &update(1), &state, Duration::from_nanos(1))
        .unwrap();
    std::thread::sleep(Duration::from_millis(1));
    assert!(
        authority
            .applyApproved(&ticket, b"uid", b"scope", update(1), &mut state)
            .is_err()
    );
}
#[test]
fn boundedGrantsAndConcurrentReplay() {
    let authority = policyApproval::new(b"scope").unwrap();
    let state = flowPolicyState::default();
    let tickets: Vec<_> = (0..64)
        .map(|_| {
            authority
                .grant(b"uid", &update(1), &state, Duration::from_secs(30))
                .unwrap()
        })
        .collect();
    assert_eq!(
        authority
            .grant(b"uid", &update(1), &state, Duration::from_secs(30))
            .err()
            .unwrap()
            .kind(),
        ErrorKind::WouldBlock
    );
    authority.revokeAll().unwrap();
    let ticket = authority
        .grant(b"uid", &update(1), &state, Duration::from_secs(30))
        .unwrap();
    let barrier = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let first = scope.spawn(|| {
            let mut independent = flowPolicyState::default();
            barrier.wait();
            authority
                .applyApproved(&ticket, b"uid", b"scope", update(1), &mut independent)
                .is_ok()
        });
        let second = scope.spawn(|| {
            let mut independent = flowPolicyState::default();
            barrier.wait();
            authority
                .applyApproved(&ticket, b"uid", b"scope", update(1), &mut independent)
                .is_ok()
        });
        assert_ne!(first.join().unwrap(), second.join().unwrap());
    });
    drop(tickets);
    assert!(policyApproval::new(b"").is_err());
    assert!(
        authority
            .grant(b"", &update(2), &state, Duration::from_secs(1))
            .is_err()
    );
    assert!(
        authority
            .grant(b"uid", &update(2), &state, Duration::ZERO)
            .is_err()
    );
}

#[test]
fn sameRevisionChangedArgumentsAndBoundsAreRejected() {
    use unifinet::{control::firewall::subnetBlock, system::socketProtocol};
    let authority = policyApproval::new(b"scope").unwrap();
    let mut state = flowPolicyState::default();
    let ticket = authority
        .grant(b"uid", &update(1), &state, Duration::from_secs(1))
        .unwrap();
    let changed = flowPolicyUpdate::publish {
        policy: flowPolicy::new(
            1,
            &[subnetBlock {
                network: "192.0.2.0".parse().unwrap(),
                prefixLength: 24,
                port: 443,
                protocol: socketProtocol::tcp,
            }],
        )
        .unwrap(),
    };
    assert!(
        authority
            .applyApproved(&ticket, b"uid", b"scope", changed, &mut state)
            .is_err()
    );
    assert_eq!(state.revision(), 0);
    assert!(policyApproval::new(&vec![0; 4097]).is_err());
    assert!(
        authority
            .grant(&vec![0; 1025], &update(1), &state, Duration::from_secs(1))
            .is_err()
    );
    assert!(
        authority
            .grant(b"uid", &update(1), &state, Duration::from_secs(301))
            .is_err()
    );
    assert!(
        authority
            .grant(
                b"uid",
                &flowPolicyUpdate::revoke { revision: 0 },
                &state,
                Duration::from_secs(1)
            )
            .is_err()
    );
}

mod requests {
    use super::*;
    use unifinet::control::flows::{policyRequest, policyRequestSession};
    fn bytes(session: u8, id: u64) -> Vec<u8> {
        policyRequest::new([session; 32], id, update(1))
            .unwrap()
            .encode()
            .unwrap()
    }
    fn host() -> policyRequestSession {
        policyRequestSession::new([1; 32], b"nativePeer", b"scope").unwrap()
    }
    #[test]
    fn strictEnvelopeAndFailClosedAdmission() {
        let original = bytes(1, 1);
        let parsed = policyRequest::decode(&original).unwrap();
        assert_eq!(parsed.requestId(), 1);
        assert_eq!(
            parsed.update().encode().unwrap(),
            update(1).encode().unwrap()
        );
        assert_eq!(parsed.encode().unwrap(), original);
        let mut invalids = Vec::new();
        for length in 0..original.len() {
            invalids.push(original[..length].to_vec());
        }
        for offset in [0, 4, 5, 6, 7, 48] {
            let mut invalid = original.clone();
            invalid[offset] = 255;
            invalids.push(invalid);
        }
        let mut zeroSession = original.clone();
        zeroSession[8..40].fill(0);
        invalids.push(zeroSession);
        let mut zeroId = original.clone();
        zeroId[40..48].fill(0);
        invalids.push(zeroId);
        let mut trailing = original.clone();
        trailing.push(0);
        invalids.push(trailing);
        invalids.push(vec![0; 5697]);
        for invalid in invalids {
            assert!(policyRequest::decode(&invalid).is_err());
            let mut session = host();
            assert!(session.admit(&invalid).is_err());
            assert!(session.admit(&original).is_err());
        }
        assert!(policyRequest::new([0; 32], 1, update(1)).is_err());
        assert!(policyRequest::new([1; 32], 0, update(1)).is_err());
        assert!(policyRequestSession::new([1; 32], &[], b"scope").is_err());
        assert!(policyRequestSession::new([1; 32], &[0; 983], b"scope").is_err());
    }
    #[test]
    fn nativeIdentityExactRequestAndOneShotApplication() {
        let mut session = host();
        let mut state = flowPolicyState::default();
        let request = session.admit(&bytes(1, 1)).unwrap();
        let forged = policyRequest::decode(&bytes(1, 1)).unwrap();
        assert!(
            session
                .approve(&forged, b"nativePeer", &state, Duration::from_secs(1))
                .is_err()
        );
        assert!(
            session
                .approve(&request, b"claimedPeer", &state, Duration::from_secs(1))
                .is_err()
        );
        let ticket = session
            .approve(&request, b"nativePeer", &state, Duration::from_secs(1))
            .unwrap();
        session
            .applyApproved(request, &ticket, b"nativePeer", &mut state)
            .unwrap();
        assert_eq!(state.revision(), 1);
        assert!(state.snapshot().is_some());
        assert!(session.admit(&bytes(1, 1)).is_err());
        assert!(session.admit(&bytes(1, 2)).is_err());
    }
    #[test]
    fn supersededTicketsDoNotAuthorizeIdenticalLaterOperations() {
        let mut session = host();
        let mut state = flowPolicyState::default();
        let first = session.admit(&bytes(1, 1)).unwrap();
        let ticket = session
            .approve(&first, b"nativePeer", &state, Duration::from_secs(1))
            .unwrap();
        let second = session.admit(&bytes(1, 2)).unwrap();
        assert!(
            session
                .approve(&first, b"nativePeer", &state, Duration::from_secs(1))
                .is_err()
        );
        assert!(
            session
                .applyApproved(second, &ticket, b"nativePeer", &mut state)
                .is_err()
        );
        assert!(state.snapshot().is_none());
        let third = session.admit(&bytes(1, 3)).unwrap();
        let ticket = session
            .approve(&third, b"nativePeer", &state, Duration::from_secs(1))
            .unwrap();
        session
            .applyApproved(third, &ticket, b"nativePeer", &mut state)
            .unwrap();
        assert_eq!(state.revision(), 1);
    }
    #[test]
    fn wrongSessionCallerRevocationAndOutOfOrderRequestsDeny() {
        for failure in 0..4 {
            let mut session = host();
            let mut state = flowPolicyState::default();
            let request = session.admit(&bytes(1, 2)).unwrap();
            let ticket = session
                .approve(&request, b"nativePeer", &state, Duration::from_secs(1))
                .unwrap();
            match failure {
                0 => {
                    assert!(session.admit(&bytes(2, 3)).is_err());
                }
                1 => {
                    assert!(session.admit(&bytes(1, 1)).is_err());
                }
                2 => {
                    session.revoke().unwrap();
                }
                _ => {
                    assert!(
                        session
                            .applyApproved(request, &ticket, b"differentNativePeer", &mut state)
                            .is_err()
                    );
                    assert!(session.admit(&bytes(1, 3)).is_err());
                    continue;
                }
            }
            assert!(
                session
                    .applyApproved(request, &ticket, b"nativePeer", &mut state)
                    .is_err()
            );
            assert!(state.snapshot().is_none());
            assert!(session.admit(&bytes(1, 3)).is_err());
        }
    }
}

#[test]
fn crossTaskRevocationDeniesPromptCompletionAndExistingTicket() {
    use unifinet::control::flows::{policyRequest, policyRequestRevocation, policyRequestSession};
    fn requireSendSync<T: Send + Sync>() {}
    requireSendSync::<policyRequestRevocation>();
    for approvedBeforeRevocation in [false, true] {
        let mut session = policyRequestSession::new([7; 32], b"peer", b"scope").unwrap();
        let bytes = policyRequest::new([7; 32], 1, update(1))
            .unwrap()
            .encode()
            .unwrap();
        let request = session.admit(&bytes).unwrap();
        let mut state = flowPolicyState::default();
        let ticket = if approvedBeforeRevocation {
            Some(
                session
                    .approve(&request, b"peer", &state, Duration::from_secs(30))
                    .unwrap(),
            )
        } else {
            None
        };
        let handle = session.revocationHandle();
        let watcher = handle.clone();
        std::thread::spawn(move || watcher.revoke()).join().unwrap();
        handle.revoke();
        assert!(
            session
                .approve(&request, b"peer", &state, Duration::from_secs(30))
                .is_err()
        );
        if let Some(ticket) = ticket {
            assert!(
                session
                    .applyApproved(request, &ticket, b"peer", &mut state)
                    .is_err()
            );
        }
        assert_eq!(state.revision(), 0);
        assert!(state.snapshot().is_none());
        assert!(session.admit(&bytes).is_err());
        let mut fresh = policyRequestSession::new([8; 32], b"peer", b"scope").unwrap();
        let bytes = policyRequest::new([8; 32], 1, update(1))
            .unwrap()
            .encode()
            .unwrap();
        assert!(
            fresh.admit(&bytes).is_ok(),
            "Revocation is scoped to its connection"
        );
    }
}

#[test]
#[cfg(feature = "policySeal")]
fn generatedChallengeAdmitsOnlyItsOwnConnection() {
    use unifinet::control::flows::{policyRequest, policyRequestSession};
    let (mut first, firstId) = policyRequestSession::newRandom(b"peer", b"scope").unwrap();
    let (mut second, secondId) = policyRequestSession::newRandom(b"peer", b"scope").unwrap();
    assert_ne!(firstId, [0; 32]);
    assert_ne!(secondId, [0; 32]);
    assert_ne!(firstId, secondId);
    let request = policyRequest::new(firstId, 1, update(1))
        .unwrap()
        .encode()
        .unwrap();
    assert!(first.admit(&request).is_ok());
    assert!(second.admit(&request).is_err());
    let ownRequest = policyRequest::new(secondId, 1, update(1))
        .unwrap()
        .encode()
        .unwrap();
    assert!(
        second.admit(&ownRequest).is_err(),
        "Cross-session input closes the gate"
    );
    assert!(policyRequestSession::newRandom(b"", b"scope").is_err());
    assert!(policyRequestSession::newRandom(b"peer", b"").is_err());
}
