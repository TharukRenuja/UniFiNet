//! One owned, bounded native request/observation lifetime; no cached network identities.
#![allow(non_snake_case, non_upper_case_globals)]
use super::wifi::{queryError, validateScanTarget};
use crate::system::{
    timeout::remaining,
    wifi::{networkManagerScanObservation, networkManagerScanReceipt, networkManagerScanWaitError},
};
use futures_util::{
    StreamExt,
    future::{Either, select},
};
use std::{collections::HashMap, future::Future, io, time::Instant};
use zbus::{Connection, MatchRule, Message, MessageStream, zvariant::OwnedValue};
const service: &str = "org.freedesktop.NetworkManager";
const wireless: &str = "org.freedesktop.NetworkManager.Device.Wireless";
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn charge(message: &Message, limit: usize, total: &mut usize) -> io::Result<()> {
    *total = total
        .checked_add(message.data().len())
        .ok_or_else(|| invalid("Scan observation byte budget overflow"))?;
    if message.data().len() > limit || *total > 16 * 1024 * 1024 {
        return Err(invalid("Scan observation exceeds reply budget"));
    }
    Ok(())
}
fn reply(result: zbus::Result<Message>, total: &mut usize) -> io::Result<Message> {
    match result {
        Ok(message) => {
            charge(&message, 4096, total)?;
            Ok(message)
        }
        Err(error) => {
            if let zbus::Error::MethodError(_, _, message) = &error {
                charge(message, 4096, total)?;
            }
            Err(io::Error::other(error))
        }
    }
}
async fn busId(connection: &Connection, total: &mut usize) -> io::Result<String> {
    let message = reply(
        connection
            .call_method(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                "GetId",
                &(),
            )
            .await,
        total,
    )?;
    let id: String = message.body().deserialize().map_err(io::Error::other)?;
    if id.len() != 32 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid("Invalid native bus ID"));
    }
    Ok(id)
}
async fn checkOwner(connection: &Connection, owner: &str, total: &mut usize) -> io::Result<()> {
    let message = reply(
        connection
            .call_method(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                "GetNameOwner",
                &(service,),
            )
            .await,
        total,
    )?;
    let actual: String = message.body().deserialize().map_err(io::Error::other)?;
    if actual != owner {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "Scan service owner changed",
        ));
    }
    Ok(())
}
async fn property(
    connection: &Connection,
    owner: &str,
    path: &str,
    interface: &str,
    name: &str,
    total: &mut usize,
) -> io::Result<OwnedValue> {
    let message = reply(
        connection
            .call_method(
                Some(owner),
                path,
                Some("org.freedesktop.DBus.Properties"),
                "Get",
                &(interface, name),
            )
            .await,
        total,
    )?;
    message.body().deserialize().map_err(io::Error::other)
}
async fn lastScan(
    connection: &Connection,
    owner: &str,
    path: &str,
    total: &mut usize,
) -> io::Result<i64> {
    let value =
        i64::try_from(property(connection, owner, path, wireless, "LastScan", total).await?)
            .map_err(|_| invalid("Invalid native scan timestamp type"))?;
    if value < -1 {
        return Err(invalid("Invalid native scan timestamp"));
    }
    Ok(value)
}
async fn run(
    connection: Connection,
    signals: Connection,
    deadline: Instant,
    owner: &str,
    path: &str,
    attempted: &mut bool,
    receipt: &mut Option<networkManagerScanReceipt>,
) -> io::Result<networkManagerScanObservation> {
    let mut total = 0usize;
    // Isolated signal delivery cannot backpressure the command connection's replies.
    let rpcBus = busId(&connection, &mut total).await?;
    let signalBus = busId(&signals, &mut total).await?;
    if rpcBus != signalBus {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "Scan bus lifetime changed during setup",
        ));
    }
    let ownerRule = MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender("org.freedesktop.DBus")
        .map_err(io::Error::other)?
        .path("/org/freedesktop/DBus")
        .map_err(io::Error::other)?
        .interface("org.freedesktop.DBus")
        .map_err(io::Error::other)?
        .member("NameOwnerChanged")
        .map_err(io::Error::other)?
        .add_arg(service)
        .map_err(io::Error::other)?
        .build();
    let mut owners = MessageStream::for_match_rule(ownerRule, &signals, Some(8))
        .await
        .map_err(io::Error::other)?;
    let rule = MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender(owner)
        .map_err(io::Error::other)?
        .path(path)
        .map_err(io::Error::other)?
        .interface("org.freedesktop.DBus.Properties")
        .map_err(io::Error::other)?
        .member("PropertiesChanged")
        .map_err(io::Error::other)?
        .add_arg(wireless)
        .map_err(io::Error::other)?
        .build();
    let mut properties = MessageStream::for_match_rule(rule, &signals, Some(32))
        .await
        .map_err(io::Error::other)?;
    if owners.max_queued() > 8 || properties.max_queued() > 32 {
        return Err(invalid("Scan subscription queue exceeds configured limit"));
    }
    checkOwner(&connection, owner, &mut total).await?;
    let deviceType = u32::try_from(
        property(
            &connection,
            owner,
            path,
            "org.freedesktop.NetworkManager.Device",
            "DeviceType",
            &mut total,
        )
        .await?,
    )
    .map_err(|_| invalid("Invalid scan device type"))?;
    if deviceType != 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Scan target is not an ordinary Wi-Fi device",
        ));
    }
    let baseline = lastScan(&connection, owner, path, &mut total).await?;
    remaining(deadline)?;
    let options = HashMap::<&str, zbus::zvariant::Value<'_>>::new();
    *attempted = true;
    let acknowledgment = reply(
        connection
            .call_method(
                Some(owner),
                path,
                Some(wireless),
                "RequestScan",
                &(options,),
            )
            .await,
        &mut total,
    )?;
    acknowledgment
        .body()
        .deserialize::<()>()
        .map_err(io::Error::other)?;
    let accepted = networkManagerScanReceipt {
        nativeOwner: owner.to_owned(),
        nativeDevicePath: path.to_owned(),
        previousLastScanBootMs: baseline,
    };
    *receipt = Some(accepted.clone());
    for _ in 0..4096 {
        remaining(deadline)?;
        let propertyNext = std::pin::pin!(properties.next());
        let ownerNext = std::pin::pin!(owners.next());
        let message = match select(propertyNext, ownerNext).await {
            Either::Left((message, _)) => message,
            Either::Right((message, _)) => {
                let message = message
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::UnexpectedEof, "Scan owner stream ended")
                    })?
                    .map_err(io::Error::other)?;
                charge(&message, 4096, &mut total)?;
                let (name, _, new): (String, String, String) =
                    message.body().deserialize().map_err(io::Error::other)?;
                if name != service || new != owner {
                    return Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "Scan service owner changed",
                    ));
                }
                continue;
            }
        };
        let message = message
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "Scan property stream ended")
            })?
            .map_err(io::Error::other)?;
        charge(&message, 16384, &mut total)?;
        let (interface, changed, invalidated): (String, HashMap<String, OwnedValue>, Vec<String>) =
            message.body().deserialize().map_err(io::Error::other)?;
        if interface != wireless || changed.len() > 64 || invalidated.len() > 64 {
            return Err(invalid("Invalid scan property signal"));
        }
        let changedValue = changed.get("LastScan");
        let wasInvalidated = invalidated.iter().any(|name| name == "LastScan");
        if changedValue.is_some() && wasInvalidated {
            return Err(invalid("Conflicting native scan property signal"));
        }
        let timestamp = if let Some(value) = changedValue {
            i64::try_from(value).map_err(|_| invalid("Invalid scan signal timestamp type"))?
        } else if wasInvalidated {
            lastScan(&connection, owner, path, &mut total).await?
        } else {
            continue;
        };
        if timestamp < -1 {
            return Err(invalid("Invalid native scan timestamp"));
        }
        // Older/equal signals can have queued before the command connection read its baseline.
        if timestamp > baseline {
            checkOwner(&connection, owner, &mut total).await?;
            remaining(deadline)?;
            return Ok(networkManagerScanObservation {
                receipt: accepted,
                observedLastScanBootMs: timestamp,
            });
        }
    }
    Err(invalid("Scan observation signal count exceeded"))
}
pub(super) async fn observeOn(
    connection: impl Future<Output = io::Result<(Connection, Connection)>>,
    deadline: Instant,
    owner: &str,
    path: &str,
) -> io::Result<networkManagerScanObservation> {
    let mut attempted = false;
    let mut receipt = None;
    let operation = async {
        let (connection, signals) = connection.await?;
        run(
            connection,
            signals,
            deadline,
            owner,
            path,
            &mut attempted,
            &mut receipt,
        )
        .await
    };
    let result = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), operation).await;
    let result = if Instant::now() >= deadline {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Scan observation deadline expired",
        ))
    } else {
        result.unwrap_or_else(|_| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Scan observation deadline expired",
            ))
        })
    };
    result.map_err(|error| {
        io::Error::new(
            error.kind(),
            networkManagerScanWaitError {
                submissionAttempted: attempted,
                receipt,
                cause: queryError(&error),
            },
        )
    })
}
pub(crate) async fn requestAndWait(
    deadline: Instant,
    owner: &str,
    path: &str,
) -> io::Result<networkManagerScanObservation> {
    validateScanTarget(owner, path)?;
    let connection = async {
        let command = zbus::connection::Builder::system()
            .map_err(io::Error::other)?
            .method_timeout(remaining(deadline)?)
            .build()
            .await
            .map_err(io::Error::other)?;
        let signals = zbus::connection::Builder::system()
            .map_err(io::Error::other)?
            .method_timeout(remaining(deadline)?)
            .build()
            .await
            .map_err(io::Error::other)?;
        Ok((command, signals))
    };
    observeOn(connection, deadline, owner, path).await
}

#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn selectedNativeMessagesHaveSizeAggregateAndOverflowBounds() {
        let message = Message::signal("/fixture", "org.fixture.Scan", "Changed")
            .unwrap()
            .build(&vec![0u8; 16384])
            .unwrap();
        assert!(charge(&message, 16384, &mut 0).is_err());
        let small = Message::signal("/fixture", "org.fixture.Scan", "Changed")
            .unwrap()
            .build(&())
            .unwrap();
        let mut total = 16 * 1024 * 1024;
        assert!(charge(&small, 4096, &mut total).is_err());
        let mut total = usize::MAX;
        assert!(charge(&small, 4096, &mut total).is_err());
        let mut total = 0;
        charge(&small, 4096, &mut total).unwrap();
        assert_eq!(total, small.data().len());
    }
}
