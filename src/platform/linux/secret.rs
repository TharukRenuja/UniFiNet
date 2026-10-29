//! Plain Secret Service session on a pinned existing same-UID provider; no lookup or delete.
#![allow(non_snake_case, non_camel_case_types)]
use crate::control::secret::secretCreateError;
use std::{collections::HashMap, future::Future, io, sync::Arc, time::Instant};
use zbus::{
    Connection, Message,
    zvariant::{OwnedObjectPath, OwnedValue, Value},
};
use zeroize::Zeroizing;

pub(crate) struct nativeCollection {
    connection: Connection,
    owner: zbus::names::OwnedUniqueName,
    path: OwnedObjectPath,
    session: OwnedObjectPath,
    uid: u32,
}
pub(crate) struct nativeItem {
    collection: Arc<nativeCollection>,
    path: OwnedObjectPath,
    binding: String,
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid Secret Service response",
    )
}
fn failure(error: impl Into<zbus::Error>) -> io::Error {
    let kind = match error.into() {
        zbus::Error::FDO(error) => match *error {
            zbus::fdo::Error::AccessDenied(_) | zbus::fdo::Error::AuthFailed(_) => {
                io::ErrorKind::PermissionDenied
            }
            zbus::fdo::Error::NameHasNoOwner(_)
            | zbus::fdo::Error::ServiceUnknown(_)
            | zbus::fdo::Error::UnknownObject(_) => io::ErrorKind::NotFound,
            _ => io::ErrorKind::Other,
        },
        zbus::Error::MethodError(name, _, _)
            if matches!(
                name.as_str(),
                "org.freedesktop.Secret.Error.IsLocked"
                    | "org.freedesktop.DBus.Error.AccessDenied"
                    | "org.freedesktop.DBus.Error.AuthFailed"
            ) =>
        {
            io::ErrorKind::PermissionDenied
        }
        zbus::Error::MethodError(name, _, _)
            if matches!(
                name.as_str(),
                "org.freedesktop.DBus.Error.NameHasNoOwner"
                    | "org.freedesktop.DBus.Error.ServiceUnknown"
                    | "org.freedesktop.DBus.Error.UnknownObject"
            ) =>
        {
            io::ErrorKind::NotFound
        }
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, "Secret Service operation failed")
}
fn body(reply: &Message) -> io::Result<()> {
    if reply.data().len() > 16384 {
        Err(invalid())
    } else {
        Ok(())
    }
}
async fn bounded<T>(deadline: Instant, work: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    crate::system::timeout::remaining(deadline)?;
    let timer = async_io::Timer::at(deadline);
    futures_util::pin_mut!(work, timer);
    match futures_util::future::select(work, timer).await {
        futures_util::future::Either::Left((result, _)) => {
            crate::system::timeout::remaining(deadline)?;
            result
        }
        _ => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Secret Service deadline expired",
        )),
    }
}
async fn locked(
    connection: &Connection,
    owner: &str,
    path: &str,
    interface: &str,
) -> io::Result<()> {
    let reply = connection
        .call_method(
            Some(owner),
            path,
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &(interface, "Locked"),
        )
        .await
        .map_err(failure)?;
    body(&reply)?;
    let value: OwnedValue = reply.body().deserialize().map_err(|_| invalid())?;
    if bool::try_from(value).map_err(|_| invalid())? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Secret collection or item is locked",
        ));
    }
    Ok(())
}
pub(crate) async fn open(path: &str, deadline: Instant) -> io::Result<Arc<nativeCollection>> {
    bounded(deadline, async {
        let connection = Connection::session().await.map_err(failure)?;
        openOn(connection, path).await
    })
    .await
}
async fn openOn(connection: Connection, path: &str) -> io::Result<Arc<nativeCollection>> {
    let bus = zbus::fdo::DBusProxy::new(&connection)
        .await
        .map_err(failure)?;
    let owner = bus
        .get_name_owner(zbus::names::BusName::from_static_str("org.freedesktop.secrets").unwrap())
        .await
        .map_err(failure)?;
    let uid = bus
        .get_connection_unix_user(owner.clone().into())
        .await
        .map_err(failure)?;
    if uid != unsafe { libc::geteuid() } {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Secret provider principal differs from caller",
        ));
    }
    locked(
        &connection,
        owner.as_str(),
        path,
        "org.freedesktop.Secret.Collection",
    )
    .await?;
    let reply = connection
        .call_method(
            Some(owner.as_str()),
            "/org/freedesktop/secrets",
            Some("org.freedesktop.Secret.Service"),
            "OpenSession",
            &("plain", Value::from("")),
        )
        .await
        .map_err(failure)?;
    body(&reply)?;
    let (output, session): (OwnedValue, OwnedObjectPath) =
        reply.body().deserialize().map_err(|_| invalid())?;
    if !String::try_from(output).map_err(|_| invalid())?.is_empty()
        || session.as_str() == "/"
        || session.as_str().len() > 512
    {
        return Err(invalid());
    }
    drop(bus);
    let collection = Arc::new(nativeCollection {
        connection,
        owner,
        path: OwnedObjectPath::try_from(path).map_err(|_| invalid())?,
        session,
        uid,
    });
    collection.check().await?;
    Ok(collection)
}
impl nativeCollection {
    async fn check(&self) -> io::Result<()> {
        if self.uid != unsafe { libc::geteuid() } {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Secret caller principal changed",
            ));
        }
        let bus = zbus::fdo::DBusProxy::new(&self.connection)
            .await
            .map_err(failure)?;
        let owner = bus
            .get_name_owner(
                zbus::names::BusName::from_static_str("org.freedesktop.secrets").unwrap(),
            )
            .await
            .map_err(failure)?;
        if owner != self.owner
            || bus
                .get_connection_unix_user(owner.into())
                .await
                .map_err(failure)?
                != self.uid
        {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Secret provider owner changed",
            ));
        }
        Ok(())
    }
    pub(crate) async fn create(
        self: &Arc<Self>,
        key: &[u8; 32],
        binding: &str,
        deadline: Instant,
    ) -> io::Result<nativeItem> {
        let mut creationMayExist = false;
        let result = bounded(deadline, async {
            self.check().await?;
            locked(
                &self.connection,
                self.owner.as_str(),
                self.path.as_str(),
                "org.freedesktop.Secret.Collection",
            )
            .await?;
            let attributes = HashMap::from([
                ("unifinetPolicyVersion", "1"),
                ("unifinetPolicyBinding", binding),
            ]);
            let properties = HashMap::from([
                (
                    "org.freedesktop.Secret.Item.Label",
                    Value::from("unifinet policy key"),
                ),
                (
                    "org.freedesktop.Secret.Item.Attributes",
                    Value::from(attributes),
                ),
            ]);
            let mut record = Zeroizing::new(b"UNFK\x01".to_vec());
            record.extend_from_slice(&(binding.len() as u16).to_be_bytes());
            record.extend_from_slice(binding.as_bytes());
            record.extend_from_slice(key);
            let secret = (
                &self.session,
                &[] as &[u8],
                record.as_slice(),
                "application/x-unifinet-policy-key",
            );
            creationMayExist = true;
            let reply = self
                .connection
                .call_method(
                    Some(self.owner.as_str()),
                    self.path.as_str(),
                    Some("org.freedesktop.Secret.Collection"),
                    "CreateItem",
                    &(properties, secret, false),
                )
                .await
                .map_err(failure)?;
            body(&reply)?;
            let (path, prompt): (OwnedObjectPath, OwnedObjectPath) =
                reply.body().deserialize().map_err(|_| invalid())?;
            if prompt.as_str() != "/" {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Secret creation requires a prompt",
                ));
            }
            if path.as_str() == "/"
                || path.as_str().len() > 512
                || !path.as_str().starts_with(&format!("{}/", self.path))
            {
                return Err(invalid());
            }
            self.check().await?;
            Ok(nativeItem {
                collection: Arc::clone(self),
                path,
                binding: binding.to_owned(),
            })
        })
        .await;
        result.map_err(|error| io::Error::new(error.kind(), secretCreateError { creationMayExist }))
    }
}
impl nativeItem {
    pub(crate) async fn read(&self, deadline: Instant) -> io::Result<Zeroizing<[u8; 32]>> {
        bounded(deadline, async {
            let collection = &self.collection;
            collection.check().await?;
            locked(
                &collection.connection,
                collection.owner.as_str(),
                self.path.as_str(),
                "org.freedesktop.Secret.Item",
            )
            .await?;
            let reply = collection
                .connection
                .call_method(
                    Some(collection.owner.as_str()),
                    self.path.as_str(),
                    Some("org.freedesktop.Secret.Item"),
                    "GetSecret",
                    &(&collection.session,),
                )
                .await
                .map_err(failure)?;
            body(&reply)?;
            let (session, parameters, value, contentType): (
                OwnedObjectPath,
                Vec<u8>,
                Vec<u8>,
                String,
            ) = reply.body().deserialize().map_err(|_| invalid())?;
            let value = Zeroizing::new(value);
            if session != collection.session
                || !parameters.is_empty()
                || contentType != "application/x-unifinet-policy-key"
            {
                return Err(invalid());
            }
            let key = decodeKey(&value, &self.binding)?;
            collection.check().await?;
            Ok(key)
        })
        .await
    }
}
fn decodeKey(value: &[u8], binding: &str) -> io::Result<Zeroizing<[u8; 32]>> {
    let mut prefix = b"UNFK\x01".to_vec();
    prefix.extend_from_slice(&(binding.len() as u16).to_be_bytes());
    prefix.extend_from_slice(binding.as_bytes());
    if value.len() != prefix.len() + 32 || !value.starts_with(&prefix) {
        return Err(invalid());
    }
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(&value[prefix.len()..]);
    Ok(key)
}
#[cfg(test)]
#[path = "../../../tests/support/secret.rs"]
mod tests;
