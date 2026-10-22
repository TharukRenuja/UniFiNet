//! Synthetic worker scheduling only; no native scan/provider calls.
use super::*;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
fn run(future: impl std::future::Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future);
}
#[test]
fn dispatchInputBoundsPrecedeNativeCopies() {
    for target in [
        wifiScanTarget::networkManager {
            nativeOwner: "x".repeat(256),
            nativeDevicePath: "/device".into(),
        },
        wifiScanTarget::networkManager {
            nativeOwner: ":1.42".into(),
            nativeDevicePath: "x".repeat(1025),
        },
        wifiScanTarget::windowsNative {
            nativeInterfaceGuid: "x".repeat(37),
        },
        wifiScanTarget::coreWlan {
            interfaceName: "😀".repeat(128),
        },
    ] {
        assert_eq!(
            validateDispatchTarget(&target).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
    assert!(
        validateDispatchTarget(&wifiScanTarget::coreWlan {
            interfaceName: "😀".repeat(127)
        })
        .is_ok()
    );
}
#[test]
fn workerUsesAnotherThreadAndPreservesNativeCause() {
    run(async {
        let caller = std::thread::current().id();
        let result = runBlockingScan(Instant::now() + Duration::from_secs(2), move |_| {
            assert_ne!(caller, std::thread::current().id());
            Ok(wifiScanObservation::coreWlan(macosScanReceipt {
                interfaceName: "privateInterface".into(),
                returnedNetworkCount: 3,
            }))
        })
        .await
        .unwrap();
        assert!(!format!("{result:?}").contains("privateInterface"));
        let error = runBlockingScan(Instant::now() + Duration::from_secs(2), |_| {
            Err(io::Error::new(
                io::ErrorKind::Other,
                super::super::windowsScanError {
                    submissionAttempted: true,
                    nativeOsError: Some(5),
                },
            ))
        })
        .await
        .unwrap_err();
        let native = error
            .get_ref()
            .unwrap()
            .downcast_ref::<super::super::windowsScanError>()
            .unwrap();
        assert!(native.submissionAttempted);
        assert_eq!(native.nativeOsError, Some(5));
        let error = runBlockingScan(Instant::now() + Duration::from_secs(2), |_| {
            panic!("synthetic worker fault")
        })
        .await
        .unwrap_err();
        assert_eq!(
            error
                .get_ref()
                .unwrap()
                .downcast_ref::<wifiScanDispatchError>(),
            Some(&wifiScanDispatchError::workerFailed)
        );
        assert!(!format!("{error:?}").contains("synthetic worker fault"));
    });
}
#[test]
fn expiredWorkerBudgetDoesNotEnterNativeOperation() {
    let entered = Arc::new(AtomicBool::new(false));
    let marker = entered.clone();
    run(async {
        let error = runBlockingScan(Instant::now(), move |_| {
            marker.store(true, Ordering::SeqCst);
            unreachable!()
        })
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            error
                .get_ref()
                .unwrap()
                .downcast_ref::<wifiScanDispatchError>(),
            Some(&wifiScanDispatchError::queueDeadlineExpired)
        );
    });
    assert!(!entered.load(Ordering::SeqCst));
}
#[test]
fn callerCancellationDoesNotCancelStartedBlockingWork() {
    let completed = Arc::new(AtomicBool::new(false));
    let marker = completed.clone();
    run(async {
        let started = Arc::new(AtomicBool::new(false));
        let markerStarted = started.clone();
        let (release, held) = std::sync::mpsc::channel();
        let operation = runBlockingScan(Instant::now() + Duration::from_secs(3), move |_| {
            markerStarted.store(true, Ordering::SeqCst);
            held.recv_timeout(Duration::from_secs(2)).unwrap();
            marker.store(true, Ordering::SeqCst);
            Ok(wifiScanObservation::coreWlan(macosScanReceipt {
                interfaceName: "privateInterface".into(),
                returnedNetworkCount: 0,
            }))
        });
        let mut operation = Box::pin(operation);
        let receiver = Box::pin(async move {
            let until = Instant::now() + Duration::from_secs(2);
            while !started.load(Ordering::SeqCst) {
                assert!(Instant::now() < until);
                tokio::task::yield_now().await;
            }
        });
        match futures_util::future::select(operation.as_mut(), receiver).await {
            futures_util::future::Either::Right(((), _)) => (),
            _ => panic!("worker completed before release"),
        }
        drop(operation);
        assert!(!completed.load(Ordering::SeqCst));
        release.send(()).unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        while !completed.load(Ordering::SeqCst) {
            assert!(Instant::now() < until);
            tokio::task::yield_now().await;
        }
    });
    assert!(completed.load(Ordering::SeqCst));
}

#[test]
fn queuedCancellationAndQueueExpiryNeverEnterNativeWork() {
    for cancel in [true, false] {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let started = Arc::new(AtomicBool::new(false));
            let marker = started.clone();
            let (release, held) = std::sync::mpsc::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                marker.store(true, Ordering::SeqCst);
                held.recv_timeout(Duration::from_secs(3)).unwrap();
            });
            while !started.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
            let entered = Arc::new(AtomicBool::new(false));
            let marker = entered.clone();
            let deadline = Instant::now()
                + if cancel {
                    Duration::from_secs(2)
                } else {
                    Duration::from_millis(50)
                };
            let mut operation = Box::pin(runBlockingScan(deadline, move |_| {
                marker.store(true, Ordering::SeqCst);
                unreachable!()
            }));
            std::future::poll_fn(|context| {
                assert!(std::future::Future::poll(operation.as_mut(), context).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            if cancel {
                drop(operation);
                release.send(()).unwrap();
                blocker.await.unwrap();
                tokio::task::spawn_blocking(|| ()).await.unwrap();
            } else {
                let error = operation.await.unwrap_err();
                assert!(
                    !blocker.is_finished(),
                    "queue deadline must resolve before the occupied worker is released"
                );
                release.send(()).unwrap();
                blocker.await.unwrap();
                assert_eq!(error.kind(), io::ErrorKind::TimedOut);
                assert_eq!(
                    error
                        .get_ref()
                        .unwrap()
                        .downcast_ref::<wifiScanDispatchError>(),
                    Some(&wifiScanDispatchError::queueDeadlineExpired)
                );
            }
            assert!(!entered.load(Ordering::SeqCst));
        });
    }
}
