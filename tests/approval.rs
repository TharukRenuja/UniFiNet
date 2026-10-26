#![cfg(feature = "firewall")]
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
