#![allow(non_camel_case_types, non_snake_case)]
use super::*;
use std::{
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    time::Duration,
};
struct privateBus(Child);
impl Drop for privateBus {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
struct fixture(std::sync::Arc<std::sync::atomic::AtomicUsize>);
#[zbus::interface(name = "org.freedesktop.NetworkManager.Connection.Active")]
impl fixture {
    #[zbus(property, name = "State")]
    fn state(&self) -> u32 {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        1
    }
}
#[test]
fn deliveryRetainsNativeEvidenceOnOwnerLoss() {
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
        let connection = zbus::connection::Builder::address(address.trim())
            .unwrap()
            .build()
            .await
            .unwrap();
        let signals = zbus::connection::Builder::address(address.trim())
            .unwrap()
            .build()
            .await
            .unwrap();
        let path = "/org/freedesktop/NetworkManager/ActiveConnection/9";
        let ready = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let service = zbus::connection::Builder::address(address.trim())
            .unwrap()
            .name("org.freedesktop.NetworkManager")
            .unwrap()
            .serve_at(path, fixture(ready.clone()))
            .unwrap()
            .build()
            .await
            .unwrap();
        let target = networkManagerProfileReceipt {
            nativeOwner: service.unique_name().unwrap().to_string(),
            activeConnectionPath: path.into(),
        };
        let mut partial = networkManagerObservation::default();
        {
            let work = collect(
                &connection,
                &signals,
                Instant::now() + Duration::from_secs(3),
                &target,
                &mut partial,
            );
            let emit = async {
                // State Get occurs only after both subscriptions are registered.
                let waitDeadline = Instant::now() + Duration::from_secs(2);
                while ready.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                    assert!(
                        Instant::now() < waitDeadline,
                        "Baseline query did not arrive"
                    );
                    async_io::Timer::after(Duration::from_millis(1)).await;
                }
                service
                    .emit_signal(
                        None::<&str>,
                        path,
                        "org.freedesktop.NetworkManager.Connection.Active",
                        "StateChanged",
                        &(123u32, 456u32),
                    )
                    .await
                    .unwrap();
                async_io::Timer::after(Duration::from_millis(100)).await;
                service
                    .release_name("org.freedesktop.NetworkManager")
                    .await
                    .unwrap();
            };
            let capture = async {
                let (result, ()) = futures_util::future::join(work, emit).await;
                result
            };
            let timer = async_io::Timer::after(Duration::from_secs(3));
            futures_util::pin_mut!(capture, timer);
            match select(capture, timer).await {
                Either::Left((result, _)) => assert_eq!(result, Err(stop::ownerLost)),
                Either::Right(_) => panic!("Observer did not stop on owner loss"),
            }
        }
        assert_eq!(
            partial.baseline,
            Some(crate::control::wifi::networkManagerConnectionState::activating)
        );
        assert_eq!(partial.events.len(), 1);
        assert_eq!(partial.events[0].nativeReason, 456);
        assert_eq!(
            partial.events[0].state,
            crate::control::wifi::networkManagerConnectionState::other(123)
        );
        assert!(partial.baselineOrderingUncertain);
        service
            .request_name("org.freedesktop.NetworkManager")
            .await
            .unwrap();
        let missing = networkManagerProfileReceipt {
            activeConnectionPath: "/org/freedesktop/NetworkManager/ActiveConnection/10".into(),
            ..target.clone()
        };
        let error = observeOn(Instant::now() + Duration::from_secs(1), &missing, async {
            Ok((connection.clone(), signals.clone()))
        })
        .await
        .unwrap_err();
        let detail = error
            .get_ref()
            .unwrap()
            .downcast_ref::<crate::control::wifi::networkManagerObservationError>()
            .unwrap();
        assert_eq!(detail.stop, stop::providerUnavailable);
        assert!(detail.partial.baseline.is_none());
        let observed = observeOn(
            Instant::now() + Duration::from_millis(100),
            &target,
            async { Ok((connection, signals)) },
        )
        .await
        .unwrap();
        assert_eq!(observed.baseline, partial.baseline);
        assert!(observed.events.is_empty());
        assert!(observed.baselineOrderingUncertain);
        let nextRead = ready.load(std::sync::atomic::Ordering::SeqCst) + 1;
        let connection = zbus::connection::Builder::address(address.trim())
            .unwrap()
            .build()
            .await
            .unwrap();
        let signals = zbus::connection::Builder::address(address.trim())
            .unwrap()
            .build()
            .await
            .unwrap();
        let capture = observeOn(Instant::now() + Duration::from_secs(3), &target, async {
            Ok((connection, signals))
        });
        let burst = async {
            let waitDeadline = Instant::now() + Duration::from_secs(2);
            while ready.load(std::sync::atomic::Ordering::SeqCst) < nextRead {
                assert!(
                    Instant::now() < waitDeadline,
                    "Burst baseline did not arrive"
                );
                async_io::Timer::after(Duration::from_millis(1)).await;
            }
            for reason in 0u32..160 {
                service
                    .emit_signal(
                        None::<&str>,
                        path,
                        "org.freedesktop.NetworkManager.Connection.Active",
                        "StateChanged",
                        &(2u32, reason),
                    )
                    .await
                    .unwrap();
            }
        };
        let (result, ()) = futures_util::future::join(capture, burst).await;
        let error = result.unwrap_err();
        let detail = error
            .get_ref()
            .unwrap()
            .downcast_ref::<crate::control::wifi::networkManagerObservationError>()
            .unwrap();
        assert_eq!(detail.stop, stop::evidenceLimit);
        assert_eq!(detail.partial.events.len(), 128);
        for (index, event) in detail.partial.events.iter().enumerate() {
            assert_eq!(event.nativeReason, index as u32);
        }
    });
}

#[test]
fn deadlineIncludesConnectionSetupAndRetainsTypedPartial() {
    let target = networkManagerProfileReceipt {
        nativeOwner: ":1.7".into(),
        activeConnectionPath: "/org/freedesktop/NetworkManager/ActiveConnection/9".into(),
    };
    let error = async_io::block_on(observeOn(
        Instant::now() + Duration::from_millis(20),
        &target,
        std::future::pending(),
    ))
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    let detail = error
        .get_ref()
        .unwrap()
        .downcast_ref::<crate::control::wifi::networkManagerObservationError>()
        .unwrap();
    assert_eq!(detail.stop, stop::deadline);
    assert_eq!(detail.partial, networkManagerObservation::default());
}
