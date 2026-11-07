//! Bounded read-only state evidence; snapshot and signals are not atomic.
#![allow(non_snake_case)]
use crate::control::wifi::{
    networkManagerObservation, networkManagerObservationStop as stop, networkManagerProfileReceipt,
};
use futures_util::{
    StreamExt,
    future::{Either, select},
};
use std::time::Instant;
use zbus::{Connection, MatchRule, MessageStream};

async fn busId(connection: &Connection) -> Result<String, stop> {
    let reply = connection
        .call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "GetId",
            &(),
        )
        .await
        .map_err(|_| stop::providerUnavailable)?;
    if reply.data().len() > 4096 {
        return Err(stop::invalidEvidence);
    }
    reply
        .body()
        .deserialize()
        .map_err(|_| stop::invalidEvidence)
}

pub(super) async fn collect(
    connection: &Connection,
    signals: &Connection,
    deadline: Instant,
    target: &networkManagerProfileReceipt,
    partial: &mut networkManagerObservation,
) -> Result<(), stop> {
    if busId(connection).await? != busId(signals).await? {
        return Err(stop::ownerLost);
    }
    let ownerRule = MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender("org.freedesktop.DBus")
        .map_err(|_| stop::invalidEvidence)?
        .path("/org/freedesktop/DBus")
        .map_err(|_| stop::invalidEvidence)?
        .interface("org.freedesktop.DBus")
        .map_err(|_| stop::invalidEvidence)?
        .member("NameOwnerChanged")
        .map_err(|_| stop::invalidEvidence)?
        .add_arg("org.freedesktop.NetworkManager")
        .map_err(|_| stop::invalidEvidence)?
        .build();
    let mut owners = MessageStream::for_match_rule(ownerRule, signals, Some(8))
        .await
        .map_err(|_| stop::providerUnavailable)?;
    let stateRule = MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender(target.nativeOwner.as_str())
        .map_err(|_| stop::invalidEvidence)?
        .path(target.activeConnectionPath.as_str())
        .map_err(|_| stop::invalidEvidence)?
        .interface("org.freedesktop.NetworkManager.Connection.Active")
        .map_err(|_| stop::invalidEvidence)?
        .member("StateChanged")
        .map_err(|_| stop::invalidEvidence)?
        .build();
    let mut states = MessageStream::for_match_rule(stateRule, signals, Some(8))
        .await
        .map_err(|_| stop::providerUnavailable)?;
    if owners.max_queued() > 8 || states.max_queued() > 8 {
        return Err(stop::evidenceLimit);
    }
    partial.baselineOrderingUncertain = true;
    partial.baseline = Some(
        super::wifiState::query(connection, deadline, target)
            .await
            .map_err(|_| stop::providerUnavailable)?,
    );
    let mut bytes = 0usize;
    loop {
        // Select owner changes first so ready state traffic cannot hide a ready owner loss.
        let message = match select(owners.next(), states.next()).await {
            Either::Left((message, _)) => {
                let message = message
                    .ok_or(stop::streamEnded)?
                    .map_err(|_| stop::providerUnavailable)?;
                if super::wifiEvents::ownerLost(&message, target)
                    .map_err(|_| stop::invalidEvidence)?
                {
                    return Err(stop::ownerLost);
                }
                continue;
            }
            Either::Right((message, _)) => message
                .ok_or(stop::streamEnded)?
                .map_err(|_| stop::providerUnavailable)?,
        };
        if partial.events.len() >= 128
            || bytes
                .checked_add(message.data().len())
                .is_none_or(|value| value > 1024 * 1024)
        {
            return Err(stop::evidenceLimit);
        }
        super::wifiEvents::append(&message, target, &mut partial.events, &mut bytes)
            .map_err(|_| stop::invalidEvidence)?;
    }
}

#[cfg(test)]
#[path = "../../../tests/support/wifi-observer.rs"]
mod checks;

pub(crate) fn read(
    deadline: Instant,
    target: &networkManagerProfileReceipt,
) -> std::io::Result<networkManagerObservation> {
    async_io::block_on(observeOn(deadline, target, async {
        let connection = Connection::system()
            .await
            .map_err(|_| stop::providerUnavailable)?;
        let signals = Connection::system()
            .await
            .map_err(|_| stop::providerUnavailable)?;
        Ok((connection, signals))
    }))
}

async fn observeOn(
    deadline: Instant,
    target: &networkManagerProfileReceipt,
    connections: impl std::future::Future<Output = Result<(Connection, Connection), stop>>,
) -> std::io::Result<networkManagerObservation> {
    let mut partial = networkManagerObservation::default();
    let outcome = {
        let work = async {
            let (connection, signals) = connections.await?;
            collect(&connection, &signals, deadline, target, &mut partial).await
        };
        let timer = async_io::Timer::at(deadline);
        futures_util::pin_mut!(work, timer);
        match select(work, timer).await {
            Either::Left((result, _)) => result,
            Either::Right(_) => Err(stop::deadline),
        }
    };
    match outcome {
        Err(stop::deadline) if partial.baseline.is_some() => Ok(partial),
        Err(reason) => Err(crate::control::wifi::observationError(partial, reason)),
        Ok(()) => Ok(partial),
    }
}
