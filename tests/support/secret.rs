#![allow(non_snake_case, non_camel_case_types)]
use super::*;
use std::{
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    sync::Mutex,
    time::Duration,
};
struct privateBus(Child);
impl Drop for privateBus {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
struct service;
#[zbus::interface(name = "org.freedesktop.Secret.Service")]
impl service {
    #[zbus(name = "OpenSession")]
    fn openSession(
        &self,
        algorithm: &str,
        _input: Value<'_>,
    ) -> zbus::fdo::Result<(OwnedValue, OwnedObjectPath)> {
        if algorithm != "plain" {
            return Err(zbus::fdo::Error::InvalidArgs("algorithm".into()));
        }
        Ok((
            OwnedValue::try_from(Value::from("")).unwrap(),
            OwnedObjectPath::try_from("/org/freedesktop/secrets/session/test").unwrap(),
        ))
    }
}
struct collection {
    bytes: Arc<Mutex<Vec<u8>>>,
}
#[zbus::interface(name = "org.freedesktop.Secret.Collection")]
impl collection {
    #[zbus(property)]
    fn locked(&self) -> bool {
        false
    }
    #[zbus(name = "CreateItem")]
    fn createItem(
        &self,
        _properties: HashMap<String, OwnedValue>,
        secret: (OwnedObjectPath, Vec<u8>, Vec<u8>, String),
        replace: bool,
    ) -> zbus::fdo::Result<(OwnedObjectPath, OwnedObjectPath)> {
        if replace || !secret.1.is_empty() || secret.3 != "application/x-unifinet-policy-key" {
            return Err(zbus::fdo::Error::InvalidArgs("secret".into()));
        }
        *self.bytes.lock().unwrap() = secret.2;
        Ok((
            OwnedObjectPath::try_from("/org/freedesktop/secrets/collection/profile/item1").unwrap(),
            OwnedObjectPath::try_from("/").unwrap(),
        ))
    }
}
struct item {
    bytes: Arc<Mutex<Vec<u8>>>,
}
#[zbus::interface(name = "org.freedesktop.Secret.Item")]
impl item {
    #[zbus(property)]
    fn locked(&self) -> bool {
        false
    }
    #[zbus(name = "GetSecret")]
    fn getSecret(
        &self,
        session: OwnedObjectPath,
    ) -> ((OwnedObjectPath, Vec<u8>, Vec<u8>, String),) {
        ((
            session,
            vec![],
            self.bytes.lock().unwrap().clone(),
            "application/x-unifinet-policy-key".to_owned(),
        ),)
    }
}
#[test]
fn privateBusCreateReadTamperAndOwnerLoss() {
    let child = Command::new("dbus-daemon")
        .args(["--session", "--nofork", "--nopidfile", "--print-address=1"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut bus = privateBus(child);
    let mut address = String::new();
    use std::os::fd::AsRawFd;
    let output = bus.0.stdout.take().unwrap();
    let flags = unsafe { libc::fcntl(output.as_raw_fd(), libc::F_GETFL) };
    assert!(flags >= 0);
    assert_eq!(
        unsafe { libc::fcntl(output.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
        0
    );
    let mut reader = BufReader::new(output);
    let started = Instant::now();
    loop {
        match reader.read_line(&mut address) {
            Ok(0) => panic!("Private bus exited before its address"),
            Ok(_) if address.ends_with('\n') => break,
            Ok(_) => (),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
            Err(error) => panic!("Private bus address read failed: {error}"),
        }
        assert!(address.len() < 4096 && started.elapsed() < Duration::from_secs(3));
        std::thread::sleep(Duration::from_millis(5));
    }
    async_io::block_on(async {
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let provider = zbus::connection::Builder::address(address.trim())
            .unwrap()
            .name("org.freedesktop.secrets")
            .unwrap()
            .serve_at("/org/freedesktop/secrets", service)
            .unwrap()
            .serve_at(
                "/org/freedesktop/secrets/collection/profile",
                collection {
                    bytes: Arc::clone(&bytes),
                },
            )
            .unwrap()
            .serve_at(
                "/org/freedesktop/secrets/collection/profile/item1",
                item {
                    bytes: Arc::clone(&bytes),
                },
            )
            .unwrap()
            .build()
            .await
            .unwrap();
        let connection = zbus::connection::Builder::address(address.trim())
            .unwrap()
            .build()
            .await
            .unwrap();
        let collection = openOn(connection, "/org/freedesktop/secrets/collection/profile")
            .await
            .unwrap();
        let deadline = || Instant::now() + Duration::from_secs(3);
        let key = [29; 32];
        let item = collection
            .create(&key, "profile", deadline())
            .await
            .unwrap();
        assert_eq!(*item.read(deadline()).await.unwrap(), key);
        bytes.lock().unwrap()[0] ^= 1;
        assert!(item.read(deadline()).await.is_err());
        provider
            .release_name("org.freedesktop.secrets")
            .await
            .unwrap();
        assert!(item.read(deadline()).await.is_err());
    });
}
#[test]
fn plainRecordBindingAndDeadlineAreStrict() {
    let mut record = b"UNFK\x01".to_vec();
    record.extend_from_slice(&7u16.to_be_bytes());
    record.extend_from_slice(b"profile");
    record.extend_from_slice(&[9; 32]);
    assert_eq!(*decodeKey(&record, "profile").unwrap(), [9; 32]);
    assert!(decodeKey(&record, "other").is_err());
    assert!(decodeKey(&record[..record.len() - 1], "profile").is_err());
    async_io::block_on(async {
        assert_eq!(
            bounded(Instant::now(), async { Ok(()) })
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        let error = bounded(Instant::now() + Duration::from_millis(5), async {
            std::future::pending::<()>().await;
            Ok(())
        })
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    });
}

#[test]
fn credentialAndOwnerErrorsKeepTheirCategoriesWithoutDetails() {
    for error in [
        zbus::fdo::Error::NameHasNoOwner("sensitive".into()),
        zbus::fdo::Error::ServiceUnknown("sensitive".into()),
    ] {
        let mapped = failure(error);
        assert_eq!(mapped.kind(), io::ErrorKind::NotFound);
        assert!(!mapped.to_string().contains("sensitive"));
    }
    assert_eq!(
        failure(zbus::fdo::Error::AccessDenied("private".into())).kind(),
        io::ErrorKind::PermissionDenied
    );
}
