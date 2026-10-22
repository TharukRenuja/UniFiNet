#![allow(non_camel_case_types)]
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
    deny: bool,
    bad: bool,
}
#[zbus::interface(name = "org.freedesktop.NetworkManager")]
impl fixture {
    #[zbus(name = "DeactivateConnection")]
    fn deactivateConnection(&self, path: zbus::zvariant::ObjectPath<'_>) -> zbus::fdo::Result<()> {
        assert_eq!(
            path.as_str(),
            "/org/freedesktop/NetworkManager/ActiveConnection/9"
        );
        if self.deny {
            Err(zbus::fdo::Error::AccessDenied("private detail".into()))
        } else {
            Ok(())
        }
    }

    #[zbus(name = "ActivateConnection")]
    fn activateConnection(
        &self,
        profile: zbus::zvariant::ObjectPath<'_>,
        device: zbus::zvariant::ObjectPath<'_>,
        specific: zbus::zvariant::ObjectPath<'_>,
    ) -> zbus::fdo::Result<zbus::zvariant::OwnedObjectPath> {
        assert_eq!(
            profile.as_str(),
            "/org/freedesktop/NetworkManager/Settings/1"
        );
        assert_eq!(device.as_str(), "/org/freedesktop/NetworkManager/Devices/7");
        assert_eq!(specific.as_str(), "/");
        if self.deny {
            return Err(zbus::fdo::Error::AccessDenied(
                "private native detail".into(),
            ));
        }
        Ok(zbus::zvariant::OwnedObjectPath::try_from(if self.bad {
            "/org/freedesktop/NetworkManager/ActiveConnection/notNumeric"
        } else {
            "/org/freedesktop/NetworkManager/ActiveConnection/9"
        })
        .unwrap())
    }
}
#[test]
fn privateActivationEvidence() {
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
    for (deny, bad) in [(false, false), (true, false), (false, true)] {
        let service = Builder::address(address)
            .unwrap()
            .name("org.freedesktop.NetworkManager")
            .unwrap()
            .serve_at("/org/freedesktop/NetworkManager", fixture { deny, bad })
            .unwrap()
            .build()
            .unwrap();
        let request = networkManagerProfileRequest {
            nativeOwner: service.unique_name().unwrap().to_string(),
            profilePath: "/org/freedesktop/NetworkManager/Settings/1".into(),
            devicePath: "/org/freedesktop/NetworkManager/Devices/7".into(),
        };
        let wrong = networkManagerProfileRequest {
            nativeOwner: ":999.999".into(),
            ..request.clone()
        };
        let error = setOn(&client, Instant::now() + Duration::from_secs(2), &wrong).unwrap_err();
        assert!(
            !error
                .get_ref()
                .unwrap()
                .downcast_ref::<crate::control::networkChangeError>()
                .unwrap()
                .submissionAttempted
        );
        let result = setOn(&client, Instant::now() + Duration::from_secs(2), &request);
        if deny || bad {
            let error = result.unwrap_err();
            assert_eq!(
                error.kind(),
                if deny {
                    io::ErrorKind::PermissionDenied
                } else {
                    io::ErrorKind::InvalidData
                }
            );
            let detail = error
                .get_ref()
                .unwrap()
                .downcast_ref::<crate::control::networkChangeError>()
                .unwrap();
            assert!(detail.submissionAttempted);
            assert_eq!(detail.nativeAcknowledged, bad);
            assert!(!format!("{error:?}").contains("private native detail"));
        } else {
            assert!(result.unwrap().activeConnectionPath.ends_with("/9"));
        }
        let target = networkManagerProfileReceipt {
            nativeOwner: request.nativeOwner.clone(),
            activeConnectionPath: "/org/freedesktop/NetworkManager/ActiveConnection/9".into(),
        };
        let result = run(
            Instant::now() + Duration::from_secs(2),
            profileOperation::deactivate(&target),
            std::future::ready(Ok(client.inner().clone())),
        );
        if deny {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        } else {
            assert_eq!(result.unwrap(), target);
        }
        assert!(
            service
                .release_name("org.freedesktop.NetworkManager")
                .unwrap()
        );
    }
}
