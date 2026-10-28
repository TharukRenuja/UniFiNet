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
            assert_eq!(
                unifinet::control::authorization::checkLinuxActionInteractive(
                    sender, action, 0, timeout
                )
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
        #[cfg(feature = "hostPolicy")]
        {
            use unifinet::control::{
                authorization::{linuxBusPrincipal, linuxPolicyActions},
                flows::{flowPolicyState, flowPolicyUpdate, policyRequest, policyRequestSession},
            };
            let principal = linuxBusPrincipal(sender, result.callerUid).unwrap();
            let mut session =
                policyRequestSession::new([7; 32], &principal, b"native-proof").unwrap();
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
                    result.callerUid,
                    &state,
                    sender,
                    Duration::from_secs(3),
                    Duration::from_secs(1),
                )
                .await
            {
                Ok(ticket) => {
                    session
                        .applyApproved(request, &ticket, &principal, &mut state)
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
#[cfg(feature = "hostPolicy")]
fn invalidRequestCannotReachNativeAuthorization() {
    use unifinet::control::{
        authorization::{linuxBusPrincipal, linuxPolicyActions},
        flows::{flowPolicyState, flowPolicyUpdate, policyRequest, policyRequestSession},
    };
    async_io::block_on(async {
        for revoked in [false, true] {
            let mut session = policyRequestSession::new(
                [1; 32],
                &linuxBusPrincipal(":1.2", 1000).unwrap(),
                b"scope",
            )
            .unwrap();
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
            let callerUid = if revoked { 1000 } else { 1001 };
            let result = actions
                .approveRequest(
                    &session,
                    &request,
                    callerUid,
                    &flowPolicyState::default(),
                    ":1.2",
                    Duration::ZERO,
                    Duration::from_secs(1),
                )
                .await;
            assert!(
                matches!(result, Err(error) if error.kind() == io::ErrorKind::PermissionDenied)
            );
            let interactive = actions
                .approveInteractiveRequest(
                    &session,
                    &request,
                    callerUid,
                    &flowPolicyState::default(),
                    ":1.2",
                    Duration::ZERO,
                    Duration::from_secs(1),
                )
                .await;
            assert!(
                matches!(interactive, Err(error) if error.kind() == io::ErrorKind::PermissionDenied)
            );
        }
    });
}

#[test]
#[cfg(feature = "hostPolicy")]
fn canonicalBusPrincipalsSeparateConnectionsAndUsers() {
    use unifinet::control::authorization::linuxBusPrincipal;
    assert_ne!(
        linuxBusPrincipal(":1.2", 1000).unwrap(),
        linuxBusPrincipal(":1.3", 1000).unwrap()
    );
    assert_ne!(
        linuxBusPrincipal(":1.2", 1000).unwrap(),
        linuxBusPrincipal(":1.2", 1001).unwrap()
    );
    for sender in ["", "org.client", ":", ":12", ":1..2", ":.1", ":1.", ":1.é"] {
        assert!(linuxBusPrincipal(sender, 1000).is_err());
    }
    assert!(linuxBusPrincipal(":1.2", u32::MAX).is_err());
    assert!(linuxBusPrincipal(&format!(":1.{}", "2".repeat(256)), 1000).is_err());
}

#[test]
#[ignore = "Explicit user-initiated native password dialog check; no command or policy is executed"]
#[cfg(target_os = "linux")]
fn nativeInteractiveOwnBusName() {
    use unifinet::control::authorization::{
        actionAuthorizationTimeout, checkLinuxActionInteractive,
    };
    async_io::block_on(async {
        let connection = zbus::Connection::system().await.unwrap();
        let sender = connection.unique_name().unwrap().as_str();
        let bus = zbus::fdo::DBusProxy::new(&connection).await.unwrap();
        let owner = bus
            .get_name_owner(zbus::names::BusName::try_from("org.freedesktop.PolicyKit1").unwrap())
            .await
            .unwrap();
        let uid = bus.get_connection_unix_user(owner.into()).await.unwrap();
        println!("Native authorization check only: no command or network policy will be executed.");
        match checkLinuxActionInteractive(
            sender,
            "org.freedesktop.policykit.exec",
            uid,
            Duration::from_secs(30),
        )
        .await
        {
            Ok(result) => println!(
                "authorized={} challenge={}",
                result.authorized, result.challenge
            ),
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                let detail = error
                    .get_ref()
                    .unwrap()
                    .downcast_ref::<actionAuthorizationTimeout>()
                    .unwrap();
                println!(
                    "timedOut=true cancellationAcknowledged={}",
                    detail.cancellationAcknowledged
                );
                assert!(detail.cancellationAcknowledged);
            }
            Err(error) => panic!("Native authorization failed: {error}"),
        }
    });
}
