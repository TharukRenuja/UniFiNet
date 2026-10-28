#![allow(non_snake_case)]
use crate::control::authorization::actionAuthorization;
use std::{collections::HashMap, io, time::Instant};
use zbus::{Connection, names::BusName, zvariant::Value};
fn failure(_: impl std::fmt::Display) -> io::Error {
    io::Error::other("Native authorization check failed")
}
fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Authorization peer changed or is untrusted",
    )
}
pub(crate) async fn check(
    sender: &str,
    action: &str,
    expectedAuthorityUid: u32,
    deadline: Instant,
) -> io::Result<actionAuthorization> {
    let work = async {
        let connection = Connection::system().await.map_err(failure)?;
        let bus = zbus::fdo::DBusProxy::new(&connection)
            .await
            .map_err(failure)?;
        let name = BusName::try_from("org.freedesktop.PolicyKit1").unwrap();
        let owner = bus.get_name_owner(name.clone()).await.map_err(failure)?;
        if bus
            .get_connection_unix_user(owner.clone().into())
            .await
            .map_err(failure)?
            != expectedAuthorityUid
        {
            return Err(denied());
        }
        let subject = BusName::try_from(sender).map_err(failure)?;
        let uid = bus
            .get_connection_unix_user(subject.clone())
            .await
            .map_err(failure)?;
        let mut details = HashMap::new();
        details.insert("name", Value::from(sender));
        let reply = connection
            .call_method(
                Some(owner.as_str()),
                "/org/freedesktop/PolicyKit1/Authority",
                Some("org.freedesktop.PolicyKit1.Authority"),
                "CheckAuthorization",
                &(
                    ("system-bus-name", details),
                    action,
                    HashMap::<&str, &str>::new(),
                    0u32,
                    "",
                ),
            )
            .await
            .map_err(failure)?;
        let result = decode(&reply, uid)?;
        if bus.get_name_owner(name).await.map_err(failure)? != owner
            || bus
                .get_connection_unix_user(subject)
                .await
                .map_err(failure)?
                != uid
        {
            return Err(denied());
        }
        Ok(result)
    };
    let timer = async_io::Timer::at(deadline);
    futures_util::pin_mut!(work, timer);
    match futures_util::future::select(work, timer).await {
        futures_util::future::Either::Left((result, _)) if Instant::now() < deadline => result,
        _ => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Authorization deadline expired",
        )),
    }
}

fn decode(reply: &zbus::Message, callerUid: u32) -> io::Result<actionAuthorization> {
    if reply.data().len() > 16384 || reply.body().signature().to_string() != "(bba{ss})" {
        return Err(failure("Oversized reply"));
    }
    let ((authorized, challenge, _),): ((bool, bool, HashMap<String, String>),) =
        reply.body().deserialize().map_err(failure)?;
    if authorized && challenge {
        return Err(failure("Contradictory authorization result"));
    }
    Ok(actionAuthorization {
        authorized,
        challenge,
        callerUid,
    })
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn nativeResultRejectsWrongShapeAndBounds() {
        let call = zbus::Message::method_call("/test", "Check")
            .unwrap()
            .build(&())
            .unwrap();
        for (authorized, challenge) in [(false, false), (true, false), (false, true)] {
            let reply = zbus::Message::method_return(&call.header())
                .unwrap()
                .build(&((authorized, challenge, HashMap::<String, String>::new()),))
                .unwrap();
            assert_eq!(
                decode(&reply, 1000).unwrap(),
                actionAuthorization {
                    authorized,
                    challenge,
                    callerUid: 1000,
                }
            );
        }
        let reply = zbus::Message::method_return(&call.header())
            .unwrap()
            .build(&(true, false))
            .unwrap();
        assert!(decode(&reply, 1000).is_err());
        let reply = zbus::Message::method_return(&call.header())
            .unwrap()
            .build(&((true, true, HashMap::<String, String>::new()),))
            .unwrap();
        assert!(decode(&reply, 1000).is_err());
        let mut details = HashMap::new();
        details.insert("large", "x".repeat(16384));
        let reply = zbus::Message::method_return(&call.header())
            .unwrap()
            .build(&((true, false, details),))
            .unwrap();
        assert!(decode(&reply, 1000).is_err());
    }
}
