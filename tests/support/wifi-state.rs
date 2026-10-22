#![allow(non_camel_case_types, non_snake_case)]
use super::*;
use std::{
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    time::Duration,
};
use zbus::blocking::connection::Builder;
struct privateBus(Child);
impl Drop for privateBus {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
struct fixture {
    value: u32,
}
#[zbus::interface(name = "org.freedesktop.NetworkManager.Connection.Active")]
impl fixture {
    #[zbus(property, name = "State")]
    fn state(&self) -> u32 {
        self.value
    }
}
#[test]
fn privatePinnedStateQueries() {
    let child = Command::new("dbus-daemon")
        .args(["--session", "--nofork", "--nopidfile", "--print-address=1"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut bus = privateBus(child);
    let mut address = String::new();
    BufReader::new(bus.0.stdout.take().unwrap())
        .read_line(&mut address)
        .unwrap();
    let address = address.trim();
    let client = Builder::address(address).unwrap().build().unwrap();
    for value in [0, 1, 2, 3, 4, 123] {
        let service = Builder::address(address)
            .unwrap()
            .name("org.freedesktop.NetworkManager")
            .unwrap()
            .serve_at(
                "/org/freedesktop/NetworkManager/ActiveConnection/9",
                fixture { value },
            )
            .unwrap()
            .build()
            .unwrap();
        let target = networkManagerProfileReceipt {
            nativeOwner: service.unique_name().unwrap().to_string(),
            activeConnectionPath: "/org/freedesktop/NetworkManager/ActiveConnection/9".into(),
        };
        let result = async_io::block_on(query(
            client.inner(),
            Instant::now() + Duration::from_secs(2),
            &target,
        ))
        .unwrap();
        assert_eq!(result, connectionState(value));
        let wrong = networkManagerProfileReceipt {
            nativeOwner: ":999.999".into(),
            ..target.clone()
        };
        assert_eq!(
            async_io::block_on(query(
                client.inner(),
                Instant::now() + Duration::from_secs(2),
                &wrong
            ))
            .unwrap_err()
            .kind(),
            io::ErrorKind::NotFound
        );
        let missing = networkManagerProfileReceipt {
            activeConnectionPath: "/org/freedesktop/NetworkManager/ActiveConnection/10".into(),
            ..target
        };
        assert!(
            async_io::block_on(query(
                client.inner(),
                Instant::now() + Duration::from_secs(2),
                &missing
            ))
            .is_err()
        );
        assert!(
            service
                .release_name("org.freedesktop.NetworkManager")
                .unwrap()
        );
    }
}
