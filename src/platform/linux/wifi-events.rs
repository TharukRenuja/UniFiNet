//! Exact native state signal decoding and bounded retained evidence.
#![allow(non_snake_case)]
use crate::control::wifi::{
    connectionState, networkManagerProfileReceipt, networkManagerStateEvent,
};
use std::io;
pub(super) fn append(
    message: &zbus::Message,
    target: &networkManagerProfileReceipt,
    events: &mut Vec<networkManagerStateEvent>,
    totalBytes: &mut usize,
) -> io::Result<()> {
    if message.data().len() > 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Oversized connection state signal",
        ));
    }
    let header = message.header();
    if header.message_type() != zbus::message::Type::Signal
        || header.sender().map(|value| value.as_str()) != Some(target.nativeOwner.as_str())
        || header.path().map(|value| value.as_str()) != Some(target.activeConnectionPath.as_str())
        || header.interface().map(|value| value.as_str())
            != Some("org.freedesktop.NetworkManager.Connection.Active")
        || header.member().map(|value| value.as_str()) != Some("StateChanged")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Connection state signal identity mismatch",
        ));
    }
    let total = totalBytes
        .checked_add(message.data().len())
        .filter(|value| *value <= 1024 * 1024)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Connection observation byte limit reached",
            )
        })?;
    if events.len() >= 128 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Connection observation event limit reached",
        ));
    }
    let (state, reason): (u32, u32) = message.body().deserialize().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid connection state signal body",
        )
    })?;
    events.push(networkManagerStateEvent {
        state: connectionState(state),
        nativeReason: reason,
    });
    *totalBytes = total;
    Ok(())
}
#[cfg(test)]
mod checks {
    use super::*;
    fn signal(owner: &str, path: &str, state: u32, reason: u32) -> zbus::Message {
        zbus::Message::signal(
            path,
            "org.freedesktop.NetworkManager.Connection.Active",
            "StateChanged",
        )
        .unwrap()
        .sender(owner)
        .unwrap()
        .build(&(state, reason))
        .unwrap()
    }
    #[test]
    fn exactNativeIdentityAndBounds() {
        let target = networkManagerProfileReceipt {
            nativeOwner: ":1.7".into(),
            activeConnectionPath: "/org/freedesktop/NetworkManager/ActiveConnection/9".into(),
        };
        let mut events = Vec::new();
        let mut bytes = 0;
        let valid = signal(&target.nativeOwner, &target.activeConnectionPath, 123, 456);
        append(&valid, &target, &mut events, &mut bytes).unwrap();
        assert_eq!(events[0].state, connectionState(123));
        assert_eq!(events[0].nativeReason, 456);
        for bad in [
            signal(":1.8", &target.activeConnectionPath, 2, 0),
            signal(&target.nativeOwner, "/wrong", 2, 0),
        ] {
            assert!(append(&bad, &target, &mut events, &mut bytes).is_err());
            assert_eq!(events.len(), 1);
        }
        let malformed = zbus::Message::signal(
            target.activeConnectionPath.as_str(),
            "org.freedesktop.NetworkManager.Connection.Active",
            "StateChanged",
        )
        .unwrap()
        .sender(target.nativeOwner.as_str())
        .unwrap()
        .build(&"private bad body")
        .unwrap();
        assert!(append(&malformed, &target, &mut events, &mut bytes).is_err());
        for (interface, member) in [
            ("org.other.Interface", "StateChanged"),
            ("org.freedesktop.NetworkManager.Connection.Active", "Other"),
        ] {
            let bad =
                zbus::Message::signal(target.activeConnectionPath.as_str(), interface, member)
                    .unwrap()
                    .sender(target.nativeOwner.as_str())
                    .unwrap()
                    .build(&(2u32, 0u32))
                    .unwrap();
            let previousBytes = bytes;
            assert!(append(&bad, &target, &mut events, &mut bytes).is_err());
            assert_eq!(events.len(), 1);
            assert_eq!(bytes, previousBytes);
        }
        let oversized = zbus::Message::signal(
            target.activeConnectionPath.as_str(),
            "org.freedesktop.NetworkManager.Connection.Active",
            "StateChanged",
        )
        .unwrap()
        .sender(target.nativeOwner.as_str())
        .unwrap()
        .build(&vec![0u8; 4097])
        .unwrap();
        let previousBytes = bytes;
        assert!(append(&oversized, &target, &mut events, &mut bytes).is_err());
        assert_eq!(events.len(), 1);
        assert_eq!(bytes, previousBytes);
        let mut full = vec![events[0]; 128];
        assert!(append(&valid, &target, &mut full, &mut bytes).is_err());
        assert_eq!(full.len(), 128);
        let old = events.clone();
        let mut total = 1024 * 1024;
        assert!(append(&valid, &target, &mut events, &mut total).is_err());
        assert_eq!(events, old);
        assert_eq!(total, 1024 * 1024);
    }
}

/// Validate bus-owned service-name changes separately from provider-owned state signals.
pub(super) fn ownerLost(
    message: &zbus::Message,
    target: &networkManagerProfileReceipt,
) -> io::Result<bool> {
    let header = message.header();
    if message.data().len() > 4096
        || header.message_type() != zbus::message::Type::Signal
        || header.sender().map(|value| value.as_str()) != Some("org.freedesktop.DBus")
        || header.path().map(|value| value.as_str()) != Some("/org/freedesktop/DBus")
        || header.interface().map(|value| value.as_str()) != Some("org.freedesktop.DBus")
        || header.member().map(|value| value.as_str()) != Some("NameOwnerChanged")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid owner-change signal identity",
        ));
    }
    let (name, old, new): (String, String, String) = message
        .body()
        .deserialize()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Invalid owner-change body"))?;
    if name != "org.freedesktop.NetworkManager" || old.len() > 256 || new.len() > 256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid owner-change target",
        ));
    }
    Ok(new != target.nativeOwner)
}
#[cfg(test)]
mod ownerChecks {
    use super::*;
    fn signal(sender: &str, name: &str, new: &str) -> zbus::Message {
        zbus::Message::signal(
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "NameOwnerChanged",
        )
        .unwrap()
        .sender(sender)
        .unwrap()
        .build(&(name, ":1.7", new))
        .unwrap()
    }
    #[test]
    fn onlyTrustedBusCanReportOwnerLoss() {
        let target = networkManagerProfileReceipt {
            nativeOwner: ":1.7".into(),
            activeConnectionPath: "/org/freedesktop/NetworkManager/ActiveConnection/9".into(),
        };
        assert!(
            !ownerLost(
                &signal(
                    "org.freedesktop.DBus",
                    "org.freedesktop.NetworkManager",
                    ":1.7"
                ),
                &target
            )
            .unwrap()
        );
        assert!(
            ownerLost(
                &signal("org.freedesktop.DBus", "org.freedesktop.NetworkManager", ""),
                &target
            )
            .unwrap()
        );
        assert!(
            ownerLost(
                &signal(
                    "org.freedesktop.DBus",
                    "org.freedesktop.NetworkManager",
                    ":1.8"
                ),
                &target
            )
            .unwrap()
        );
        assert!(
            ownerLost(
                &signal(":1.8", "org.freedesktop.NetworkManager", ""),
                &target
            )
            .is_err()
        );
        assert!(
            ownerLost(
                &signal("org.freedesktop.DBus", "org.other.Service", ""),
                &target
            )
            .is_err()
        );
    }
}
