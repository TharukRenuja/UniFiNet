//! Read-only pinned native active-connection state; no activation or secret methods.
#![allow(non_snake_case)]
use crate::{
    control::wifi::{connectionState, networkManagerConnectionState, networkManagerProfileReceipt},
    system::timeout::remaining,
};
use std::{io, time::Instant};
fn failure(_: zbus::Error) -> io::Error {
    io::Error::other("Native connection state query failed")
}
pub(crate) fn read(
    deadline: Instant,
    target: &networkManagerProfileReceipt,
) -> io::Result<networkManagerConnectionState> {
    async_io::block_on(async {
        let work = async {
            remaining(deadline)?;
            let connection = zbus::connection::Builder::system()
                .map_err(failure)?
                .build()
                .await
                .map_err(failure)?;
            query(&connection, deadline, target).await
        };
        let timer = async_io::Timer::at(deadline);
        futures_util::pin_mut!(work, timer);
        match futures_util::future::select(work, timer).await {
            futures_util::future::Either::Left((result, _)) => result,
            futures_util::future::Either::Right(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Native state deadline expired",
            )),
        }
    })
}
pub(super) async fn query(
    connection: &zbus::Connection,
    deadline: Instant,
    target: &networkManagerProfileReceipt,
) -> io::Result<networkManagerConnectionState> {
    let bus = zbus::fdo::DBusProxy::new(connection)
        .await
        .map_err(failure)?;
    let name = zbus::names::BusName::try_from("org.freedesktop.NetworkManager")
        .map_err(|_| io::Error::other("Invalid service name"))?;
    let before = bus
        .get_name_owner(name.clone())
        .await
        .map_err(|_| io::Error::other("Native owner lookup failed"))?;
    if before.as_str() != target.nativeOwner {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Native connection owner changed",
        ));
    }
    remaining(deadline)?;
    let reply = connection
        .call_method(
            Some(before.as_str()),
            target.activeConnectionPath.as_str(),
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &("org.freedesktop.NetworkManager.Connection.Active", "State"),
        )
        .await
        .map_err(failure)?;
    if reply.data().len() > 2048 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Oversized native state reply",
        ));
    }
    let value: zbus::zvariant::OwnedValue = reply
        .body()
        .deserialize()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Invalid native state reply"))?;
    let value = u32::try_from(value)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Invalid native state type"))?;
    let after = bus
        .get_name_owner(name)
        .await
        .map_err(|_| io::Error::other("Native owner lookup failed"))?;
    if after != before {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "Native owner changed during query",
        ));
    }
    remaining(deadline)?;
    Ok(connectionState(value))
}
#[cfg(test)]
#[path = "../../../tests/support/wifi-state.rs"]
mod checks;
