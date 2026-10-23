#![allow(non_snake_case, non_camel_case_types)]
use super::*;
use std::{
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};
struct privateBus(Child);
impl Drop for privateBus {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
struct rootFixture(Arc<Mutex<Vec<OwnedObjectPath>>>);
#[zbus::interface(name = "org.freedesktop.NetworkManager")]
impl rootFixture {
    #[zbus(property, name = "ActiveConnections")]
    fn activeConnections(&self) -> Vec<OwnedObjectPath> {
        self.0.lock().unwrap().clone()
    }
}
struct activeFixture {
    vpn: bool,
    kind: &'static str,
    deny: bool,
    replacement: Option<Connection>,
}
#[zbus::interface(name = "org.freedesktop.NetworkManager.Connection.Active")]
impl activeFixture {
    #[zbus(property, name = "Vpn")]
    fn vpn(&self) -> bool {
        self.vpn
    }
    #[zbus(property, name = "Type")]
    fn nativeType(&self) -> &str {
        self.kind
    }
    #[zbus(property, name = "State")]
    fn state(&self) -> zbus::fdo::Result<u32> {
        if self.deny {
            Err(zbus::fdo::Error::AccessDenied(
                "private provider denial text".into(),
            ))
        } else {
            Ok(999)
        }
    }
    #[zbus(property, name = "Default")]
    fn defaultIpv4(&self) -> bool {
        true
    }
    #[zbus(property, name = "Default6")]
    async fn defaultIpv6(&self, #[zbus(connection)] connection: &Connection) -> bool {
        if let Some(replacement) = &self.replacement {
            connection.release_name(super::service).await.unwrap();
            replacement.request_name(super::service).await.unwrap();
        }
        false
    }
}
struct malformedFixture;
#[zbus::interface(name = "org.freedesktop.NetworkManager.Connection.Active")]
impl malformedFixture {
    #[zbus(property, name = "Vpn")]
    fn vpn(&self) -> &str {
        "private wrong native type"
    }
}
struct vpnFixture;
#[zbus::interface(name = "org.freedesktop.NetworkManager.VPN.Connection")]
impl vpnFixture {
    #[zbus(property, name = "VpnState")]
    fn state(&self) -> u32 {
        777
    }
}
fn path(index: u32) -> OwnedObjectPath {
    OwnedObjectPath::try_from(format!(
        "/org/freedesktop/NetworkManager/ActiveConnection/{index}"
    ))
    .unwrap()
}
#[test]
fn privateVpnInventoryKeepsProviderScopeBoundsAndNativeUnknowns() {
    let mut bus = privateBus(
        Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--nopidfile", "--print-address=1"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut address = String::new();
    BufReader::new(bus.0.stdout.take().unwrap())
        .read_line(&mut address)
        .unwrap();
    async_io::block_on(async {
        let paths = Arc::new(Mutex::new(vec![path(1), path(2), path(3)]));
        let replacement = zbus::connection::Builder::address(address.trim())
            .unwrap()
            .build()
            .await
            .unwrap();
        let provider = zbus::connection::Builder::address(address.trim())
            .unwrap()
            .name(super::service)
            .unwrap()
            .serve_at(
                "/org/freedesktop/NetworkManager",
                rootFixture(paths.clone()),
            )
            .unwrap()
            .serve_at(
                path(1),
                activeFixture {
                    vpn: true,
                    kind: "vpn",
                    deny: false,
                    replacement: None,
                },
            )
            .unwrap()
            .serve_at(path(1), vpnFixture)
            .unwrap()
            .serve_at(
                path(2),
                activeFixture {
                    vpn: false,
                    kind: "wireguard",
                    deny: false,
                    replacement: None,
                },
            )
            .unwrap()
            .serve_at(
                path(3),
                activeFixture {
                    vpn: false,
                    kind: "802-3-ethernet",
                    deny: false,
                    replacement: None,
                },
            )
            .unwrap()
            .serve_at(
                path(4),
                activeFixture {
                    vpn: true,
                    kind: "vpn",
                    deny: true,
                    replacement: None,
                },
            )
            .unwrap()
            .serve_at(path(6), malformedFixture)
            .unwrap()
            .serve_at(
                path(5),
                activeFixture {
                    vpn: false,
                    kind: "wireguard",
                    deny: false,
                    replacement: Some(replacement),
                },
            )
            .unwrap()
            .build()
            .await
            .unwrap();
        let client = zbus::connection::Builder::address(address.trim())
            .unwrap()
            .build()
            .await
            .unwrap();
        let snapshot = query(&client, Instant::now() + Duration::from_secs(3), 10)
            .await
            .unwrap();
        assert_eq!(
            snapshot.nativeOwner,
            provider.unique_name().unwrap().as_str()
        );
        assert_eq!(snapshot.connections.len(), 2);
        assert!(!snapshot.truncated);
        assert_eq!(snapshot.connections[0].nativeConnectionState, 999);
        assert_eq!(snapshot.connections[0].nativeVpnState, Some(777));
        assert!(snapshot.connections[0].nativeVpnFlag);
        assert_eq!(snapshot.connections[1].nativeConnectionType, "wireguard");
        assert_eq!(snapshot.connections[1].nativeVpnState, None);
        assert!(!snapshot.connections[1].nativeVpnFlag);
        assert!(snapshot.connections[1].defaultIpv4);
        assert!(!snapshot.connections[1].defaultIpv6);
        for limit in [0, 1] {
            let snapshot = query(&client, Instant::now() + Duration::from_secs(3), limit)
                .await
                .unwrap();
            assert_eq!(snapshot.connections.len(), limit);
            assert!(snapshot.truncated);
        }
        *paths.lock().unwrap() = vec![path(1), path(1)];
        assert_eq!(
            query(&client, Instant::now() + Duration::from_secs(3), 10)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        *paths.lock().unwrap() = vec![OwnedObjectPath::try_from("/wrong").unwrap()];
        assert_eq!(
            query(&client, Instant::now() + Duration::from_secs(3), 10)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        *paths.lock().unwrap() = vec![path(1); 5000];
        assert_eq!(
            query(&client, Instant::now() + Duration::from_secs(3), 10)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        *paths.lock().unwrap() = vec![path(6)];
        let malformed = query(&client, Instant::now() + Duration::from_secs(3), 10)
            .await
            .unwrap_err();
        assert_eq!(malformed.kind(), io::ErrorKind::InvalidData);
        assert!(!format!("{malformed:?}").contains("private"));
        *paths.lock().unwrap() = vec![path(88)];
        assert!(query(&client, Instant::now() + Duration::from_secs(3), 10)
            .await
            .is_err());
        *paths.lock().unwrap() = vec![path(4)];
        let error = query(&client, Instant::now() + Duration::from_secs(3), 10)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(!format!("{error:?}").contains("private"));
        *paths.lock().unwrap() = Vec::new();
        let snapshot = query(&client, Instant::now() + Duration::from_secs(3), 10)
            .await
            .unwrap();
        assert!(snapshot.connections.is_empty());
        assert!(!snapshot.truncated);
        *paths.lock().unwrap() = vec![path(5)];
        assert_eq!(
            query(&client, Instant::now() + Duration::from_secs(3), 10)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
    });
}
#[test]
fn totalDeadlineIncludesPendingConnectionSetup() {
    let error = async_io::block_on(run(
        Instant::now() + Duration::from_millis(10),
        1,
        std::future::pending(),
    ))
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}
