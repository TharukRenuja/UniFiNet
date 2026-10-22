#![allow(non_camel_case_types)]
//! Private service tests; never connect to the system bus.
use super::*;
use std::{
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use zbus::blocking::{connection::Builder, fdo::DBusProxy};
struct privateBus(Child);
impl Drop for privateBus {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
struct fixture {
    calls: Arc<AtomicUsize>,
    deny: bool,
    delay: bool,
}
#[zbus::interface(name = "org.freedesktop.resolve1.Manager")]
impl fixture {
    #[zbus(name = "SetLinkDNS")]
    fn setLinkDns(&self, index: i32, servers: Vec<(i32, Vec<u8>)>) -> zbus::fdo::Result<()> {
        assert_eq!(index, 7);
        assert_eq!(servers, vec![(2, vec![192, 0, 2, 53])]);
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.delay {
            std::thread::sleep(Duration::from_millis(40));
        }
        if self.deny {
            Err(zbus::fdo::Error::AccessDenied(
                "private policy details".into(),
            ))
        } else {
            Ok(())
        }
    }
}
#[test]
fn privateSubmissionAndDenialEvidence() {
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
    let client = Builder::address(address)
        .unwrap()
        .method_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let request = resolvedDnsRequest {
        interfaceIndex: 7,
        servers: vec!["192.0.2.53".parse().unwrap()],
    };
    for deny in [false, true] {
        let service = Builder::address(address)
            .unwrap()
            .name("org.freedesktop.resolve1")
            .unwrap()
            .serve_at(
                "/org/freedesktop/resolve1",
                fixture {
                    calls: calls.clone(),
                    deny,
                    delay: false,
                },
            )
            .unwrap()
            .build()
            .unwrap();
        let result = setOn(&client, Instant::now() + Duration::from_secs(2), &request);
        if deny {
            let error = result.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            let detail = error
                .get_ref()
                .unwrap()
                .downcast_ref::<crate::control::networkChangeError>()
                .unwrap();
            assert!(detail.submissionAttempted);
            assert!(!detail.nativeAcknowledged);
            assert!(!format!("{error:?}").contains("private policy details"));
        } else {
            result.unwrap();
        }
        assert!(service.release_name("org.freedesktop.resolve1").unwrap());
        let busProxy = DBusProxy::new(&client).unwrap();
        assert!(
            !busProxy
                .name_has_owner(BusName::try_from("org.freedesktop.resolve1").unwrap())
                .unwrap()
        );
        drop(service);
    }
    let service = Builder::address(address)
        .unwrap()
        .name("org.freedesktop.resolve1")
        .unwrap()
        .serve_at(
            "/org/freedesktop/resolve1",
            fixture {
                calls: calls.clone(),
                deny: false,
                delay: true,
            },
        )
        .unwrap()
        .build()
        .unwrap();
    let error = setOn(
        &client,
        Instant::now() + Duration::from_millis(20),
        &request,
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    let detail = error
        .get_ref()
        .unwrap()
        .downcast_ref::<crate::control::networkChangeError>()
        .unwrap();
    assert!(detail.submissionAttempted);
    assert!(!detail.nativeAcknowledged);
    assert!(service.release_name("org.freedesktop.resolve1").unwrap());
    drop(service);
    let before = calls.load(Ordering::SeqCst);
    let error = setOn(&client, Instant::now(), &request).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(calls.load(Ordering::SeqCst), before);
    let error = setOn(&client, Instant::now() + Duration::from_secs(2), &request).unwrap_err();
    assert!(
        !error
            .get_ref()
            .unwrap()
            .downcast_ref::<crate::control::networkChangeError>()
            .unwrap()
            .submissionAttempted
    );
}
