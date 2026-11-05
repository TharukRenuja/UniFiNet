//! Process-local quota revision and provider ownership lifecycle.
#![allow(non_snake_case, non_camel_case_types)]
use crate::control::{
    flows::flowDirection,
    packetPolicy::packetQuotaUpdate,
    packetQuota::{packetQuotaDecision, packetQuotaState},
};
use std::{io, sync::Arc};
pub(super) struct providerState {
    pub(super) quota: packetQuotaState,
    pub(super) owner: Option<Arc<()>>,
    pub(super) running: bool,
    pub(super) lastRecord: Option<Vec<u8>>,
}
impl providerState {
    pub(super) fn managed(revisionFloor: u64) -> Self {
        let quota = packetQuotaState::new();
        if revisionFloor != 0 {
            quota.revoke(revisionFloor).expect("nonzero revision floor");
        }
        Self {
            quota,
            owner: None,
            running: false,
            lastRecord: None,
        }
    }
    pub(super) fn invalidate(&mut self, owner: &Arc<()>) {
        if self.owns(owner) {
            self.lastRecord = None;
            let _ = self.quota.stop();
        }
    }
    #[cfg(test)]
    pub(super) fn receive(
        &mut self,
        owner: &Arc<()>,
        update: io::Result<(Vec<u8>, packetQuotaUpdate)>,
    ) -> io::Result<()> {
        self.receivePrepared(owner, update, |_| Ok(())).map(|_| ())
    }
    pub(super) fn receivePrepared<T>(
        &mut self,
        owner: &Arc<()>,
        update: io::Result<(Vec<u8>, packetQuotaUpdate)>,
        prepare: impl FnOnce(&packetQuotaUpdate) -> io::Result<T>,
    ) -> io::Result<Option<T>> {
        if !self.owns(owner) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "Inactive packet provider",
            ));
        }
        let result = update.and_then(|(record, update)| {
            if self.lastRecord.as_deref() == Some(record.as_slice()) && self.quota.isActive() {
                return Ok(None);
            }
            // Allocate pacing storage before granting any new packet allowance.
            let prepared = prepare(&update)?;
            match update.rules() {
                Some(rules) => self.quota.publish(update.revision(), rules)?,
                None => self.quota.revoke(update.revision())?,
            }
            self.lastRecord = Some(record);
            Ok(Some(prepared))
        });
        if result.is_err() {
            self.invalidate(owner);
        }
        result
    }
    pub(super) fn begin(&mut self, owner: &Arc<()>) -> bool {
        if self.owner.is_some() {
            return false;
        }
        self.owner = Some(owner.clone());
        self.running = true;
        true
    }
    pub(super) fn owns(&self, owner: &Arc<()>) -> bool {
        self.owner
            .as_ref()
            .is_some_and(|value| Arc::ptr_eq(value, owner))
    }
    pub(super) fn stop(&mut self, owner: &Arc<()>) {
        if self.owns(owner) {
            self.running = false;
            self.owner = None;
            self.lastRecord = None;
            let _ = self.quota.stop();
        }
    }
    pub(super) fn decide(
        &mut self,
        owner: &Arc<()>,
        direction: flowDirection,
        bytes: &[u8],
    ) -> packetQuotaDecision {
        if !self.running || !self.owns(owner) {
            return packetQuotaDecision::drop;
        }
        self.quota.decide(Some(direction), bytes)
    }
}

#[cfg(test)]
mod checks {
    use super::*;
    use crate::control::firewall::{endpointBlock, endpointQuota};
    use crate::system::socketProtocol;
    fn receive(
        state: &mut providerState,
        owner: &Arc<()>,
        update: packetQuotaUpdate,
    ) -> io::Result<()> {
        state.receive(owner, Ok((update.encode(), update)))
    }
    #[test]
    fn duplicateDeliveryPreservesConsumedBudgetAndConflictingRevisionDrops() {
        let mut bytes = Vec::new();
        etherparse::PacketBuilder::ipv4([1; 4], [2; 4], 64)
            .udp(1234, 443)
            .write(&mut bytes, b"data")
            .unwrap();
        let rule = endpointQuota {
            endpoint: endpointBlock {
                address: "2.2.2.2".parse().unwrap(),
                port: 443,
                protocol: socketProtocol::udp,
            },
            budgetBytes: bytes.len() as u64,
        };
        let mut state = providerState::managed(4);
        let owner = Arc::new(());
        assert!(state.begin(&owner));
        let update = packetQuotaUpdate::publish(5, std::slice::from_ref(&rule)).unwrap();
        receive(&mut state, &owner, update.clone()).unwrap();
        assert_eq!(
            state.decide(&owner, flowDirection::outbound, &bytes),
            packetQuotaDecision::allow
        );
        receive(&mut state, &owner, update).unwrap();
        assert_eq!(
            state.decide(&owner, flowDirection::outbound, &bytes),
            packetQuotaDecision::drop
        );
        assert_eq!(
            state.quota.usage().unwrap()[0].usedBytes,
            bytes.len() as u64
        );
        assert!(
            receive(
                &mut state,
                &owner,
                packetQuotaUpdate::publish(5, &[]).unwrap()
            )
            .is_err()
        );
        assert!(!state.quota.isActive());
        assert!(
            receive(
                &mut state,
                &owner,
                packetQuotaUpdate::publish(5, &[rule]).unwrap()
            )
            .is_err()
        );
        receive(
            &mut state,
            &owner,
            packetQuotaUpdate::publish(6, &[]).unwrap(),
        )
        .unwrap();
        state
            .receive(&owner, Err(io::Error::other("missing configuration")))
            .unwrap_err();
        assert!(!state.quota.isActive());
        assert!(
            receive(
                &mut state,
                &owner,
                packetQuotaUpdate::publish(6, &[]).unwrap()
            )
            .is_err()
        );
    }
    #[test]
    fn preparationIsAtomicAndDuplicateDoesNotResetPacing() {
        let mut state = providerState::managed(4);
        let owner = Arc::new(());
        assert!(state.begin(&owner));
        let update = packetQuotaUpdate::publish(5, &[]).unwrap();
        assert_eq!(
            state
                .receivePrepared(&owner, Ok((update.encode(), update.clone())), |_| Ok(7))
                .unwrap(),
            Some(7)
        );
        assert_eq!(
            state
                .receivePrepared(
                    &owner,
                    Ok((update.encode(), update)),
                    |_| -> io::Result<u8> { panic!("duplicate must not prepare") }
                )
                .unwrap(),
            None
        );
        let update = packetQuotaUpdate::publish(6, &[]).unwrap();
        assert!(
            state
                .receivePrepared(
                    &owner,
                    Ok((update.encode(), update)),
                    |_| -> io::Result<()> { Err(io::Error::other("allocation failed")) }
                )
                .is_err()
        );
        assert!(!state.quota.isActive());
        assert_eq!(state.quota.revision().unwrap(), 5);
        assert!(state.lastRecord.is_none());
        let update = packetQuotaUpdate::publish(5, &[]).unwrap();
        assert!(
            state
                .receivePrepared(&owner, Ok((update.encode(), update)), |_| Ok(()))
                .is_err()
        );
        let update = packetQuotaUpdate::publish(6, &[]).unwrap();
        assert_eq!(
            state
                .receivePrepared(&owner, Ok((update.encode(), update)), |_| Ok(8))
                .unwrap(),
            Some(8)
        );
    }
    #[test]
    fn quotaOnlyDeliveryExplicitlyRemovesPreparedPacing() {
        let mut state = providerState::managed(0);
        let owner = Arc::new(());
        assert!(state.begin(&owner));
        let rate = crate::control::packetPolicy::packetRate::new(
            1000,
            2,
            1000,
            std::time::Duration::from_secs(1),
        )
        .unwrap();
        let update = packetQuotaUpdate::publishPaced(1, &[], rate).unwrap();
        let prepared = state
            .receivePrepared(&owner, Ok((update.encode(), update)), |update| {
                Ok(update.pacing().cloned())
            })
            .unwrap();
        assert!(prepared.unwrap().is_some());
        let update = packetQuotaUpdate::publish(2, &[]).unwrap();
        let prepared = state
            .receivePrepared(&owner, Ok((update.encode(), update)), |update| {
                Ok(update.pacing().cloned())
            })
            .unwrap();
        assert_eq!(prepared, Some(None));
    }
    #[test]
    fn stopRevocationAndForeignOwnersCannotRestoreAllowance() {
        let mut state = providerState::managed(4);
        let old = Arc::new(());
        let new = Arc::new(());
        assert!(state.begin(&old));
        assert!(!state.begin(&new));
        receive(
            &mut state,
            &old,
            packetQuotaUpdate::publish(5, &[]).unwrap(),
        )
        .unwrap();
        assert!(receive(&mut state, &new, packetQuotaUpdate::revoke(6).unwrap()).is_err());
        assert!(state.quota.isActive());
        state.stop(&old);
        assert!(state.begin(&new));
        assert!(
            receive(
                &mut state,
                &new,
                packetQuotaUpdate::publish(5, &[]).unwrap()
            )
            .is_err()
        );
        receive(
            &mut state,
            &new,
            packetQuotaUpdate::publish(6, &[]).unwrap(),
        )
        .unwrap();
        state.stop(&old);
        assert!(state.running && state.owns(&new));
        assert_eq!(
            state.decide(&old, flowDirection::outbound, &[]),
            packetQuotaDecision::drop
        );
        assert!(receive(&mut state, &new, packetQuotaUpdate::revoke(5).unwrap()).is_err());
        assert!(!state.quota.isActive());
        receive(&mut state, &new, packetQuotaUpdate::revoke(6).unwrap()).unwrap();
        receive(&mut state, &new, packetQuotaUpdate::revoke(6).unwrap()).unwrap();
        assert!(
            receive(
                &mut state,
                &new,
                packetQuotaUpdate::publish(6, &[]).unwrap()
            )
            .is_err()
        );
        assert_eq!(state.quota.revision().unwrap(), 6);
    }
    #[test]
    fn pacedReplayCannotDowngradeAtTheSameRevision() {
        use crate::control::packetPolicy::packetRate;
        use std::time::Duration;
        let mut state = providerState::managed(1);
        let owner = Arc::new(());
        assert!(state.begin(&owner));
        let rate = packetRate::new(1024, 4, 4096, Duration::from_secs(1)).unwrap();
        let paced = packetQuotaUpdate::publishPaced(2, &[], rate.clone()).unwrap();
        assert_eq!(
            state
                .receivePrepared(&owner, Ok((paced.encode(), paced.clone())), |update| Ok(
                    update.pacing().cloned()
                ))
                .unwrap(),
            Some(Some(rate))
        );
        assert!(
            state
                .receivePrepared(&owner, Ok((paced.encode(), paced)), |_| -> io::Result<()> {
                    panic!("replay must preserve the queue")
                })
                .unwrap()
                .is_none()
        );
        let downgrade = packetQuotaUpdate::publish(2, &[]).unwrap();
        assert!(
            state
                .receivePrepared(&owner, Ok((downgrade.encode(), downgrade)), |update| Ok(
                    update.pacing().cloned()
                ))
                .is_err()
        );
        assert!(!state.quota.isActive());
        let newer = packetQuotaUpdate::publish(3, &[]).unwrap();
        assert_eq!(
            state
                .receivePrepared(&owner, Ok((newer.encode(), newer)), |update| Ok(update
                    .pacing()
                    .cloned()))
                .unwrap(),
            Some(None)
        );
    }
}
