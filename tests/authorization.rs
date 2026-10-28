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
        #[cfg(feature = "firewall")]
        {
            use unifinet::control::{
                authorization::linuxPolicyActions,
                flows::{flowPolicyState, flowPolicyUpdate, policyRequest, policyRequestSession},
            };
            let mut session =
                policyRequestSession::new([7; 32], sender.as_bytes(), b"native-proof").unwrap();
            let bytes = policyRequest::new([7; 32], 1, flowPolicyUpdate::revoke { revision: 1 })
                .unwrap()
                .encode()
                .unwrap();
            let request = session.admit(&bytes).unwrap();
            let mut state = flowPolicyState::default();
            let actions = linuxPolicyActions {
                publish: "org.freedesktop.policykit.exec",
                revoke: "org.freedesktop.policykit.exec",
                authorityUid: uid,
            };
            match actions
                .approveRequest(
                    &session,
                    &request,
                    sender.as_bytes(),
                    &state,
                    sender,
                    Duration::from_secs(3),
                    Duration::from_secs(1),
                )
                .await
            {
                Ok(ticket) => {
                    session
                        .applyApproved(request, &ticket, sender.as_bytes(), &mut state)
                        .unwrap();
                    assert_eq!(state.revision(), 1);
                }
                Err(error) => {
                    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                    assert_eq!(state.revision(), 0);
                }
            }
        }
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

#[test]
#[cfg(feature = "firewall")]
fn invalidRequestCannotReachNativeAuthorization() {
    use unifinet::control::{
        authorization::linuxPolicyActions,
        flows::{flowPolicyState, flowPolicyUpdate, policyRequest, policyRequestSession},
    };
    async_io::block_on(async {
        for revoked in [false, true] {
            let mut session = policyRequestSession::new([1; 32], b"peer", b"scope").unwrap();
            let bytes = policyRequest::new([1; 32], 1, flowPolicyUpdate::revoke { revision: 1 })
                .unwrap()
                .encode()
                .unwrap();
            let request = session.admit(&bytes).unwrap();
            if revoked {
                session.revocationHandle().revoke();
            }
            let actions = linuxPolicyActions {
                publish: "",
                revoke: "",
                authorityUid: 0,
            };
            let principal = if revoked {
                b"peer".as_slice()
            } else {
                b"wrong".as_slice()
            };
            let result = actions
                .approveRequest(
                    &session,
                    &request,
                    principal,
                    &flowPolicyState::default(),
                    "invalid",
                    Duration::ZERO,
                    Duration::from_secs(1),
                )
                .await;
            assert!(
                matches!(result, Err(error) if error.kind() == io::ErrorKind::PermissionDenied)
            );
        }
    });
}
