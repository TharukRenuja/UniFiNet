#![cfg(feature = "actionAuth")]
#![allow(non_snake_case)]
use std::{io, time::Duration};
use unifinet::control::authorization::checkLinuxAction;
#[test]
fn invalidChecksNeverReachTheBus() {
    async_io::block_on(async {
        for (sender, action, timeout) in [
            ("org.client", "org.test.action", Duration::from_secs(1)),
            (":1.2", "", Duration::from_secs(1)),
            (":1.2", "org.test.action", Duration::ZERO),
        ] {
            assert_eq!(
                checkLinuxAction(sender, action, 0, timeout)
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    });
}
#[test]
#[ignore = "Explicit read-only system-bus polkit check; requires an existing native authority"]
#[cfg(target_os = "linux")]
fn nativeNoninteractiveOwnBusName() {
    async_io::block_on(async {
        let connection = zbus::Connection::system().await.unwrap();
        let sender = connection.unique_name().unwrap().as_str();
        let bus = zbus::fdo::DBusProxy::new(&connection).await.unwrap();
        let owner = bus
            .get_name_owner(zbus::names::BusName::try_from("org.freedesktop.PolicyKit1").unwrap())
            .await
            .unwrap();
        // Fixture readback only; production gets its expected UID from trusted deployment.
        let uid = bus.get_connection_unix_user(owner.into()).await.unwrap();
        let result = checkLinuxAction(
            sender,
            "org.freedesktop.policykit.exec",
            uid,
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        assert!(!(result.authorized && result.challenge));
        let wrongUid = if uid == 0 { 1 } else { 0 };
        assert_eq!(
            checkLinuxAction(
                sender,
                "org.freedesktop.policykit.exec",
                wrongUid,
                Duration::from_secs(3)
            )
            .await
            .unwrap_err()
            .kind(),
            io::ErrorKind::PermissionDenied
        );
    });
}
