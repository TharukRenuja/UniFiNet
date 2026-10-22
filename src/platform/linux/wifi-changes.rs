#![allow(non_snake_case)]
use crate::{
    control::{
        finishChange,
        wifi::{networkManagerProfileReceipt, networkManagerProfileRequest},
    },
    system::timeout::remaining,
};
use std::{io, time::Instant};
use zbus::names::BusName;
fn failure(error: zbus::Error) -> io::Error {
    let kind = match &error {
        zbus::Error::MethodError(name, _, _)
            if name.as_str() == "org.freedesktop.DBus.Error.AccessDenied"
                || name.as_str() == "org.freedesktop.NetworkManager.PermissionDenied" =>
        {
            io::ErrorKind::PermissionDenied
        }
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, "Native profile activation failed")
}
pub(crate) fn activate(
    deadline: Instant,
    request: &networkManagerProfileRequest,
) -> io::Result<networkManagerProfileReceipt> {
    run(deadline, request, async {
        zbus::connection::Builder::system()
            .map_err(failure)?
            .build()
            .await
            .map_err(failure)
    })
}
#[cfg(test)]
fn setOn(
    connection: &zbus::blocking::Connection,
    deadline: Instant,
    request: &networkManagerProfileRequest,
) -> io::Result<networkManagerProfileReceipt> {
    run(
        deadline,
        request,
        std::future::ready(Ok(connection.inner().clone())),
    )
}
fn run(
    deadline: Instant,
    request: &networkManagerProfileRequest,
    connection: impl std::future::Future<Output = io::Result<zbus::Connection>>,
) -> io::Result<networkManagerProfileReceipt> {
    let mut attempted = false;
    let mut acknowledged = false;
    let result = async_io::block_on(async {
        let work = async {
            crate::control::wifi::validate(request)?;
            remaining(deadline)?;
            let connection = connection.await?;
            let bus = zbus::fdo::DBusProxy::new(&connection)
                .await
                .map_err(failure)?;
            let name = BusName::try_from("org.freedesktop.NetworkManager")
                .map_err(|_| io::Error::other("Invalid native service name"))?;
            let owner = bus
                .get_name_owner(name)
                .await
                .map_err(|_| io::Error::other("Native resolved owner unavailable"))?;
            if owner.as_str() != request.nativeOwner {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "Native profile owner changed",
                ));
            }
            remaining(deadline)?;
            attempted = true;
            let reply = connection
                .call_method(
                    Some(owner.as_str()),
                    "/org/freedesktop/NetworkManager",
                    Some("org.freedesktop.NetworkManager"),
                    "ActivateConnection",
                    &(
                        zbus::zvariant::ObjectPath::try_from(request.profilePath.as_str())
                            .map_err(|_| io::Error::other("Invalid profile path"))?,
                        zbus::zvariant::ObjectPath::try_from(request.devicePath.as_str())
                            .map_err(|_| io::Error::other("Invalid device path"))?,
                        zbus::zvariant::ObjectPath::try_from("/").unwrap(),
                    ),
                )
                .await
                .map_err(failure)?;
            acknowledged = true;
            if reply.data().len() > 4096 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Oversized activation acknowledgement",
                ));
            }
            let path: zbus::zvariant::OwnedObjectPath =
                reply.body().deserialize().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Invalid activation acknowledgement",
                    )
                })?;
            if !crate::control::wifi::numbered(
                path.as_str(),
                "/org/freedesktop/NetworkManager/ActiveConnection/",
            ) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Invalid active connection path",
                ));
            }
            Ok(networkManagerProfileReceipt {
                nativeOwner: owner.to_string(),
                activeConnectionPath: path.to_string(),
            })
        };
        let timer = async_io::Timer::at(deadline);
        futures_util::pin_mut!(work, timer);
        match futures_util::future::select(work, timer).await {
            futures_util::future::Either::Left((result, _)) => result,
            futures_util::future::Either::Right(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Activation request deadline expired",
            )),
        }
    });
    match result {
        Ok(receipt) => {
            finishChange(deadline, Ok(()), attempted, acknowledged)?;
            Ok(receipt)
        }
        Err(error) => {
            finishChange(deadline, Err(error), attempted, acknowledged)?;
            unreachable!()
        }
    }
}
#[cfg(test)]
#[path = "../../../tests/support/wifi-control.rs"]
mod privateChecks;
