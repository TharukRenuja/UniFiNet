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
async fn bounded<T>(
    deadline: Instant,
    work: impl std::future::Future<Output = io::Result<T>>,
) -> io::Result<T> {
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let timer = async_io::Timer::at(deadline);
    futures_util::pin_mut!(work, timer);
    match futures_util::future::select(work, timer).await {
        futures_util::future::Either::Left((result, _)) if Instant::now() < deadline => result,
        _ => Err(io::ErrorKind::TimedOut.into()),
    }
}
#[allow(non_upper_case_globals)]
const cancellationId: &str = "unifinet.action";
#[allow(non_camel_case_types)]
struct cancellationGuard {
    connection: Connection,
    owner: zbus::names::OwnedUniqueName,
    armed: bool,
}
async fn cancel(connection: &Connection, owner: &str) -> bool {
    let deadline = Instant::now() + std::time::Duration::from_secs(1);
    bounded(deadline, async {
        let reply = connection
            .call_method(
                Some(owner),
                "/org/freedesktop/PolicyKit1/Authority",
                Some("org.freedesktop.PolicyKit1.Authority"),
                "CancelCheckAuthorization",
                &(cancellationId,),
            )
            .await
            .map_err(failure)?;
        reply.body().deserialize::<()>().map_err(failure)
    })
    .await
    .is_ok()
}
impl cancellationGuard {
    async fn cancel(&mut self) -> bool {
        let acknowledged = cancel(&self.connection, self.owner.as_str()).await;
        self.armed = false;
        acknowledged
    }
}
impl Drop for cancellationGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let connection = self.connection.clone();
        let owner = self.owner.clone();
        self.connection
            .executor()
            .spawn(
                async move {
                    let _ = cancel(&connection, owner.as_str()).await;
                },
                "unifinet action cancellation",
            )
            .detach();
    }
}
pub(crate) async fn check(
    sender: &str,
    action: &str,
    expectedAuthorityUid: u32,
    deadline: Instant,
    interactive: bool,
) -> io::Result<actionAuthorization> {
    let connection = bounded(deadline, async {
        Connection::system().await.map_err(failure)
    })
    .await?;
    checkOn(
        connection,
        sender,
        action,
        expectedAuthorityUid,
        deadline,
        interactive,
    )
    .await
}
async fn checkOn(
    connection: Connection,
    sender: &str,
    action: &str,
    expectedAuthorityUid: u32,
    deadline: Instant,
    interactive: bool,
) -> io::Result<actionAuthorization> {
    let mut cancellation = None;
    let result = bounded(deadline, async {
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
        if interactive {
            // Each check owns a fresh bus connection, so this ID has no sibling check there.
            cancellation = Some(cancellationGuard {
                connection: connection.clone(),
                owner: owner.clone(),
                armed: true,
            });
        }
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
                    u32::from(interactive),
                    if interactive { cancellationId } else { "" },
                ),
            )
            .await
            .map_err(failure)?;
        if let Some(guard) = cancellation.as_mut() {
            guard.armed = false;
        }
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
    })
    .await;
    match result {
        Err(error) if error.kind() == io::ErrorKind::TimedOut => {
            let acknowledged = match cancellation.as_mut() {
                Some(guard) if guard.armed => guard.cancel().await,
                _ => false,
            };
            if interactive {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    crate::control::authorization::actionAuthorizationTimeout {
                        cancellationAcknowledged: acknowledged,
                    },
                ))
            } else {
                Err(error)
            }
        }
        result => result,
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

#[cfg(test)]
mod cancellationChecks {
    use super::*;
    use std::{
        io::BufRead,
        process::{Child, Command, Stdio},
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };
    #[allow(non_camel_case_types)]
    struct privateBus {
        child: Child,
        address: String,
    }
    impl privateBus {
        fn start() -> Self {
            let mut child = Command::new("dbus-daemon")
                .args(["--session", "--nofork", "--print-address=1"])
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let stdout = child.stdout.take().unwrap();
            let (send, receive) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let mut address = String::new();
                let result = std::io::BufReader::new(stdout).read_line(&mut address);
                let _ = send.send(result.map(|_| address));
            });
            let mut bus = Self {
                child,
                address: String::new(),
            };
            bus.address = receive
                .recv_timeout(Duration::from_secs(2))
                .unwrap()
                .unwrap()
                .trim()
                .to_owned();
            assert!(!bus.address.is_empty());
            bus
        }
    }
    impl Drop for privateBus {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    #[allow(non_camel_case_types)]
    struct fakeAuthority {
        checks: Arc<AtomicUsize>,
        cancels: Arc<AtomicUsize>,
        caller: Arc<Mutex<Option<String>>>,
        refuseCancel: bool,
    }
    #[zbus::interface(name = "org.freedesktop.PolicyKit1.Authority")]
    impl fakeAuthority {
        #[zbus(name = "CheckAuthorization")]
        async fn checkAuthorization(
            &self,
            subject: (String, HashMap<String, zbus::zvariant::OwnedValue>),
            action: String,
            details: HashMap<String, String>,
            flags: u32,
            cancellation: String,
            #[zbus(header)] header: zbus::message::Header<'_>,
        ) -> (bool, bool, HashMap<String, String>) {
            assert_eq!(subject.0, "system-bus-name");
            assert_eq!(action, "org.test.action");
            assert!(details.is_empty());
            assert_eq!(flags, 1);
            assert_eq!(cancellation, cancellationId);
            *self.caller.lock().unwrap() = Some(header.sender().unwrap().as_str().to_owned());
            self.checks.fetch_add(1, Ordering::SeqCst);
            let end = Instant::now() + Duration::from_secs(2);
            while self.cancels.load(Ordering::SeqCst) == 0 && Instant::now() < end {
                async_io::Timer::after(Duration::from_millis(5)).await;
            }
            (true, false, HashMap::new())
        }
        #[zbus(name = "CancelCheckAuthorization")]
        async fn cancelCheckAuthorization(
            &self,
            cancellation: String,
            #[zbus(header)] header: zbus::message::Header<'_>,
        ) -> zbus::fdo::Result<()> {
            assert_eq!(cancellation, cancellationId);
            assert_eq!(
                self.caller.lock().unwrap().as_deref(),
                Some(header.sender().unwrap().as_str())
            );
            self.cancels.fetch_add(1, Ordering::SeqCst);
            if self.refuseCancel {
                Err(zbus::fdo::Error::Failed(
                    "fixture cancellation refused".into(),
                ))
            } else {
                Ok(())
            }
        }
    }
    #[test]
    fn timeoutRejectsLateApprovalAndReportsCancellationAcknowledgement() {
        for refuseCancel in [false, true] {
            let bus = privateBus::start();
            async_io::block_on(async {
                let checks = Arc::new(AtomicUsize::new(0));
                let cancels = Arc::new(AtomicUsize::new(0));
                let service = zbus::connection::Builder::address(bus.address.as_str())
                    .unwrap()
                    .name("org.freedesktop.PolicyKit1")
                    .unwrap()
                    .serve_at(
                        "/org/freedesktop/PolicyKit1/Authority",
                        fakeAuthority {
                            checks: checks.clone(),
                            cancels: cancels.clone(),
                            caller: Arc::new(Mutex::new(None)),
                            refuseCancel,
                        },
                    )
                    .unwrap()
                    .build()
                    .await
                    .unwrap();
                let connection = zbus::connection::Builder::address(bus.address.as_str())
                    .unwrap()
                    .build()
                    .await
                    .unwrap();
                let subject = service.unique_name().unwrap().as_str();
                let daemon = zbus::fdo::DBusProxy::new(&connection).await.unwrap();
                let uid = daemon
                    .get_connection_unix_user(BusName::try_from(subject).unwrap())
                    .await
                    .unwrap();
                let error = checkOn(
                    connection,
                    subject,
                    "org.test.action",
                    uid,
                    Instant::now() + Duration::from_millis(100),
                    true,
                )
                .await
                .unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::TimedOut);
                let detail = error
                    .get_ref()
                    .unwrap()
                    .downcast_ref::<crate::control::authorization::actionAuthorizationTimeout>()
                    .unwrap();
                assert_eq!(detail.cancellationAcknowledged, !refuseCancel);
                assert_eq!(checks.load(Ordering::SeqCst), 1);
                assert_eq!(cancels.load(Ordering::SeqCst), 1);
            });
        }
    }
    #[test]
    fn droppedCheckSchedulesSameConnectionCancellation() {
        let bus = privateBus::start();
        async_io::block_on(async {
            let checks = Arc::new(AtomicUsize::new(0));
            let cancels = Arc::new(AtomicUsize::new(0));
            let service = zbus::connection::Builder::address(bus.address.as_str())
                .unwrap()
                .name("org.freedesktop.PolicyKit1")
                .unwrap()
                .serve_at(
                    "/org/freedesktop/PolicyKit1/Authority",
                    fakeAuthority {
                        checks: checks.clone(),
                        cancels: cancels.clone(),
                        caller: Arc::new(Mutex::new(None)),
                        refuseCancel: false,
                    },
                )
                .unwrap()
                .build()
                .await
                .unwrap();
            let connection = zbus::connection::Builder::address(bus.address.as_str())
                .unwrap()
                .build()
                .await
                .unwrap();
            let subject = service.unique_name().unwrap().as_str();
            let daemon = zbus::fdo::DBusProxy::new(&connection).await.unwrap();
            let uid = daemon
                .get_connection_unix_user(BusName::try_from(subject).unwrap())
                .await
                .unwrap();
            let mut work = Box::pin(checkOn(
                connection,
                subject,
                "org.test.action",
                uid,
                Instant::now() + Duration::from_secs(2),
                true,
            ));
            let end = Instant::now() + Duration::from_secs(1);
            while checks.load(Ordering::SeqCst) == 0 {
                assert!(Instant::now() < end);
                let timer = async_io::Timer::after(Duration::from_millis(5));
                futures_util::pin_mut!(timer);
                assert!(matches!(
                    futures_util::future::select(work.as_mut(), timer).await,
                    futures_util::future::Either::Right(_)
                ));
            }
            drop(work);
            while cancels.load(Ordering::SeqCst) == 0 {
                assert!(Instant::now() < end);
                async_io::Timer::after(Duration::from_millis(5)).await;
            }
            assert_eq!(cancels.load(Ordering::SeqCst), 1);
        });
    }
}
