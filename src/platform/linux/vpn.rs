//! Pinned read-only NetworkManager active VPN metadata; no settings/secret methods.
#![allow(non_snake_case)]
use crate::system::{
    timeout::remaining,
    vpn::{networkManagerVpnConnection, networkManagerVpnSnapshot},
};
use std::{collections::HashSet, io, time::Instant};
use zbus::{
    Connection,
    zvariant::{OwnedObjectPath, OwnedValue},
};
#[allow(non_upper_case_globals)]
const service: &str = "org.freedesktop.NetworkManager";
#[allow(non_upper_case_globals)]
const active: &str = "org.freedesktop.NetworkManager.Connection.Active";
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid native VPN inventory evidence",
    )
}
fn failure(error: zbus::Error) -> io::Error {
    let kind = match error {
        zbus::Error::MethodError(name, _, _)
            if matches!(
                name.as_str(),
                "org.freedesktop.DBus.Error.AccessDenied"
                    | "org.freedesktop.DBus.Error.AuthFailed"
                    | "org.freedesktop.NetworkManager.PermissionDenied"
            ) =>
        {
            io::ErrorKind::PermissionDenied
        }
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, "Native VPN inventory query failed")
}
async fn property(
    connection: &Connection,
    owner: &str,
    path: &str,
    interface: &str,
    name: &str,
    bytes: &mut usize,
) -> io::Result<OwnedValue> {
    let reply = connection
        .call_method(
            Some(owner),
            path,
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &(interface, name),
        )
        .await
        .map_err(failure)?;
    *bytes = bytes
        .checked_add(reply.data().len())
        .filter(|total| *total <= 1024 * 1024)
        .ok_or_else(invalid)?;
    if reply.data().len() > 65536 {
        return Err(invalid());
    }
    reply.body().deserialize().map_err(|_| invalid())
}
async fn query(
    connection: &Connection,
    deadline: Instant,
    maxRecords: usize,
) -> io::Result<networkManagerVpnSnapshot> {
    let bus = zbus::fdo::DBusProxy::new(connection)
        .await
        .map_err(failure)?;
    let name = zbus::names::BusName::try_from(service).map_err(|_| invalid())?;
    let owner = bus
        .get_name_owner(name.clone())
        .await
        .map_err(|_| io::Error::other("VPN provider owner unavailable"))?;
    let mut bytes = 0usize;
    let paths = Vec::<OwnedObjectPath>::try_from(
        property(
            connection,
            owner.as_str(),
            "/org/freedesktop/NetworkManager",
            service,
            "ActiveConnections",
            &mut bytes,
        )
        .await?,
    )
    .map_err(|_| invalid())?;
    if paths.len() > 4096 {
        return Err(invalid());
    }
    let mut seen = HashSet::new();
    for path in &paths {
        let suffix = path
            .as_str()
            .strip_prefix("/org/freedesktop/NetworkManager/ActiveConnection/")
            .ok_or_else(invalid)?;
        if suffix.is_empty()
            || suffix.len() > 20
            || !suffix.bytes().all(|byte| byte.is_ascii_digit())
            || !seen.insert(path.as_str())
        {
            return Err(invalid());
        }
    }
    let mut snapshot = networkManagerVpnSnapshot {
        nativeOwner: owner.to_string(),
        connections: Vec::new(),
        truncated: false,
    };
    for path in paths {
        remaining(deadline)?;
        let vpn = bool::try_from(
            property(
                connection,
                owner.as_str(),
                path.as_str(),
                active,
                "Vpn",
                &mut bytes,
            )
            .await?,
        )
        .map_err(|_| invalid())?;
        let nativeType = String::try_from(
            property(
                connection,
                owner.as_str(),
                path.as_str(),
                active,
                "Type",
                &mut bytes,
            )
            .await?,
        )
        .map_err(|_| invalid())?;
        if nativeType.is_empty()
            || nativeType.len() > 128
            || nativeType.chars().any(char::is_control)
        {
            return Err(invalid());
        }
        if !vpn && nativeType != "wireguard" {
            continue;
        }
        if snapshot.connections.len() == maxRecords {
            snapshot.truncated = true;
            break;
        }
        let state = u32::try_from(
            property(
                connection,
                owner.as_str(),
                path.as_str(),
                active,
                "State",
                &mut bytes,
            )
            .await?,
        )
        .map_err(|_| invalid())?;
        let vpnState = if vpn {
            Some(
                u32::try_from(
                    property(
                        connection,
                        owner.as_str(),
                        path.as_str(),
                        "org.freedesktop.NetworkManager.VPN.Connection",
                        "VpnState",
                        &mut bytes,
                    )
                    .await?,
                )
                .map_err(|_| invalid())?,
            )
        } else {
            None
        };
        let defaultIpv4 = bool::try_from(
            property(
                connection,
                owner.as_str(),
                path.as_str(),
                active,
                "Default",
                &mut bytes,
            )
            .await?,
        )
        .map_err(|_| invalid())?;
        let defaultIpv6 = bool::try_from(
            property(
                connection,
                owner.as_str(),
                path.as_str(),
                active,
                "Default6",
                &mut bytes,
            )
            .await?,
        )
        .map_err(|_| invalid())?;
        snapshot.connections.push(networkManagerVpnConnection {
            activeConnectionPath: path.to_string(),
            nativeConnectionType: nativeType,
            nativeVpnFlag: vpn,
            nativeConnectionState: state,
            nativeVpnState: vpnState,
            defaultIpv4,
            defaultIpv6,
        });
    }
    if bus
        .get_name_owner(name)
        .await
        .map_err(|_| io::Error::other("VPN provider owner unavailable"))?
        != owner
    {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "VPN provider changed during inventory",
        ));
    }
    remaining(deadline)?;
    Ok(snapshot)
}
pub(crate) fn read(deadline: Instant, maxRecords: usize) -> io::Result<networkManagerVpnSnapshot> {
    async_io::block_on(run(deadline, maxRecords, async {
        Connection::system().await.map_err(failure)
    }))
}
async fn run(
    deadline: Instant,
    maxRecords: usize,
    connection: impl std::future::Future<Output = io::Result<Connection>>,
) -> io::Result<networkManagerVpnSnapshot> {
    let work = async {
        remaining(deadline)?;
        let connection = connection.await?;
        query(&connection, deadline, maxRecords).await
    };
    let timer = async_io::Timer::at(deadline);
    futures_util::pin_mut!(work, timer);
    match futures_util::future::select(work, timer).await {
        futures_util::future::Either::Left((result, _)) => result,
        futures_util::future::Either::Right(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "VPN inventory deadline expired",
        )),
    }
}
#[cfg(test)]
#[path = "../../../tests/support/vpn.rs"]
mod checks;

#[cfg(feature = "vpnControl")]
pub(crate) fn deactivate(
    deadline: Instant,
    target: &crate::control::vpn::networkManagerVpnTarget,
) -> io::Result<()> {
    async_io::block_on(deactivateRun(deadline, target, async {
        Connection::system().await.map_err(failure)
    }))
}
#[cfg(feature = "vpnControl")]
async fn deactivateRun(
    deadline: Instant,
    target: &crate::control::vpn::networkManagerVpnTarget,
    connection: impl std::future::Future<Output = io::Result<Connection>>,
) -> io::Result<()> {
    let mut attempted = false;
    let mut acknowledged = false;
    let result = {
        let work = async {
            crate::control::vpn::validate(target)?;
            remaining(deadline)?;
            let connection = connection.await?;
            let snapshot = query(&connection, deadline, 4096).await?;
            if snapshot.nativeOwner != target.nativeOwner || snapshot.truncated {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "VPN owner or inventory changed",
                ));
            }
            if !snapshot
                .connections
                .iter()
                .any(|row| row.activeConnectionPath == target.activeConnectionPath)
            {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "VPN target absent from current provider inventory",
                ));
            }
            remaining(deadline)?;
            let path = zbus::zvariant::ObjectPath::try_from(target.activeConnectionPath.as_str())
                .map_err(|_| invalid())?;
            attempted = true;
            let reply = connection
                .call_method(
                    Some(target.nativeOwner.as_str()),
                    "/org/freedesktop/NetworkManager",
                    Some(service),
                    "DeactivateConnection",
                    &(path,),
                )
                .await
                .map_err(failure)?;
            acknowledged = true;
            if reply.data().len() > 4096 {
                return Err(invalid());
            }
            reply.body().deserialize::<()>().map_err(|_| invalid())?;
            let bus = zbus::fdo::DBusProxy::new(&connection)
                .await
                .map_err(failure)?;
            let owner = bus
                .get_name_owner(zbus::names::BusName::try_from(service).map_err(|_| invalid())?)
                .await
                .map_err(|error| failure(error.into()))?;
            if owner.as_str() != target.nativeOwner {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "VPN provider changed after submission",
                ));
            }
            Ok(())
        };
        let timer = async_io::Timer::at(deadline);
        futures_util::pin_mut!(work, timer);
        match futures_util::future::select(work, timer).await {
            futures_util::future::Either::Left((result, _)) => result,
            futures_util::future::Either::Right(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "VPN deactivation deadline expired",
            )),
        }
    };
    crate::control::finishChange(deadline, result, attempted, acknowledged)
}
