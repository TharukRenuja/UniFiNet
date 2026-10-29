#![allow(non_snake_case)]
use std::{io, net::TcpListener, time::Duration};
use unifinet::diagnostics::probeTcp;

fn assertRefusalOrDeadline(error: &io::Error, elapsed: Duration, timeout: Duration) {
    match error.kind() {
        io::ErrorKind::ConnectionRefused => assert!(error.raw_os_error().is_some()),
        io::ErrorKind::TimedOut => assert!(elapsed >= timeout),
        _ => panic!("Unexpected closed-port outcome: {error}"),
    }
}


#[test]
fn handshakeSendsNoApplicationData() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap();
    let result = probeTcp(target, Duration::from_secs(1)).unwrap();
    assert_eq!(result.target, target);
    let local = result.connection.unwrap();
    assert!(local.ip().is_loopback());
    assert_ne!(local.port(), 0);
    let (mut stream, peer) = listener.accept().unwrap();
    assert_eq!(peer, local);
    stream
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let mut bytes = [0; 1];
    assert_eq!(std::io::Read::read(&mut stream, &mut bytes).unwrap(), 0);
}

#[test]
fn refusalPreservesNativeErrorAndTiming() {
    // shortcut: a just-closed local port can be reused; isolate fixtures if CI sees contention.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap();
    drop(listener);
    let started = std::time::Instant::now();
    let result = probeTcp(target, Duration::from_secs(1)).unwrap();
    assert_eq!(result.target, target);
    let error = result.connection.unwrap_err();
    assertRefusalOrDeadline(&error, result.elapsed, Duration::from_secs(1));
    assert!(result.elapsed <= started.elapsed());
}

#[test]
fn invalidTimeoutsAreRejected() {
    let target = "127.0.0.1:1".parse().unwrap();
    for timeout in [Duration::ZERO, Duration::MAX] {
        assert_eq!(
            probeTcp(target, timeout).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}

#[cfg(feature = "diagnosticsAsync")]
mod asynchronous {
    use super::*;
    use unifinet::diagnostics::probeTcpAsync;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    #[test]
    fn nativeHandshakeClosesWithoutApplicationData() {
        runtime().block_on(async {
            for address in ["127.0.0.1:0", "[::1]:0"] {
                let listener = tokio::net::TcpListener::bind(address).await.unwrap();
                let target = listener.local_addr().unwrap();
                let started = std::time::Instant::now();
                let result = probeTcpAsync(target, Duration::from_secs(1)).await.unwrap();
                assert_eq!(result.target, target);
                assert!(result.elapsed <= started.elapsed());
                let local = result.connection.unwrap();
                let (stream, peer) =
                    tokio::time::timeout(Duration::from_secs(1), listener.accept())
                        .await
                        .unwrap()
                        .unwrap();
                assert_eq!(peer, local);
                tokio::time::timeout(Duration::from_secs(1), async {
                    loop {
                        stream.readable().await.unwrap();
                        match stream.try_read(&mut [0; 1]) {
                            Ok(count) => {
                                assert_eq!(count, 0);
                                break;
                            }
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                            Err(error) => panic!("{error}"),
                        }
                    }
                })
                .await
                .unwrap();
            }
        });
    }

    #[test]
    fn refusalRetainsNativeError() {
        runtime().block_on(async {
            // shortcut: this closed port may be reused; isolate if CI sees contention.
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let target = listener.local_addr().unwrap();
            drop(listener);
            let result = probeTcpAsync(target, Duration::from_secs(1)).await.unwrap();
            let error = result.connection.unwrap_err();
            assertRefusalOrDeadline(&error, result.elapsed, Duration::from_secs(1));
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pendingAttemptCancellationAndLateCompletion() {
        use std::{
            future::Future,
            task::{Context, Waker},
        };
        let runtime = runtime();
        for cancel in [true, false] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let target = listener.local_addr().unwrap();
            let mut attempt = Box::pin(probeTcpAsync(target, Duration::from_millis(30)));
            {
                let _entered = runtime.enter();
                // No reactor turn has delivered readiness for this newly registered socket.
                assert!(
                    attempt
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_pending()
                );
            }
            if cancel {
                drop(attempt);
            } else {
                std::thread::sleep(Duration::from_millis(50));
                let result = runtime.block_on(attempt).unwrap();
                assert_eq!(
                    result.connection.unwrap_err().kind(),
                    io::ErrorKind::TimedOut
                );
            }
            listener.set_nonblocking(true).unwrap();
            runtime.block_on(async {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let (stream, _) = tokio::time::timeout(Duration::from_secs(1), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
                tokio::time::timeout(Duration::from_secs(1), async {
                    loop {
                        stream.readable().await.unwrap();
                        match stream.try_read(&mut [0; 1]) {
                            Ok(count) => {
                                assert_eq!(count, 0);
                                break;
                            }
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                            Err(error) => panic!("{error}"),
                        }
                    }
                })
                .await
                .unwrap();
            });
        }
    }

    #[test]
    fn invalidAndUnpolledProbesDoNotConnect() {
        runtime().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = listener.local_addr().unwrap();
            for timeout in [Duration::ZERO, Duration::MAX] {
                assert_eq!(
                    probeTcpAsync(target, timeout).await.unwrap_err().kind(),
                    io::ErrorKind::InvalidInput
                );
            }
            drop(probeTcpAsync(target, Duration::from_secs(1)));
            assert!(
                tokio::time::timeout(Duration::from_millis(30), listener.accept())
                    .await
                    .is_err()
            );
        });
    }
}

#[cfg(feature = "diagnosticsAsync")]
#[test]
fn explicitTargetListPreservesOrderAndRejectsInvalidBoundsBeforeTraffic() {
    use unifinet::diagnostics::probeTcpTargetsAsync;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(3), async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let target = listener.local_addr().unwrap();
                let timeout = Duration::from_secs(1);
                assert!(probeTcpTargetsAsync(&[], timeout).await.is_err());
                assert!(
                    probeTcpTargetsAsync(&vec![target; 257], timeout)
                        .await
                        .is_err()
                );
                for timeout in [Duration::ZERO, Duration::MAX] {
                    assert!(probeTcpTargetsAsync(&[target], timeout).await.is_err());
                }
                assert!(
                    tokio::time::timeout(Duration::from_millis(10), listener.accept())
                        .await
                        .is_err()
                );
                let refused = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let refusedTarget = refused.local_addr().unwrap();
                drop(refused);
                let targets = [target, refusedTarget, target];
                let reports = probeTcpTargetsAsync(&targets, timeout).await.unwrap();
                assert_eq!(reports.len(), targets.len());
                assert_eq!(
                    reports
                        .iter()
                        .map(|report| report.target)
                        .collect::<Vec<_>>(),
                    targets
                );
                assert!(reports[0].connection.is_ok());
                assertRefusalOrDeadline(
                    reports[1].connection.as_ref().unwrap_err(),
                    reports[1].elapsed,
                    timeout,
                );
                assert!(reports[2].connection.is_ok());
                for _ in 0..2 {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    use tokio::io::AsyncReadExt;
                    assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
                }
            })
            .await
            .unwrap();
        });
}

#[cfg(all(feature = "diagnosticsAsync", target_os = "linux"))]
#[test]
fn cancelledTargetListClosesCurrentAttemptAndNeverStartsNextTarget() {
    use std::{
        future::Future,
        task::{Context, Waker},
    };
    use unifinet::diagnostics::probeTcpTargetsAsync;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let first = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let next = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let targets = [first.local_addr().unwrap(), next.local_addr().unwrap()];
    let mut attempt = Box::pin(probeTcpTargetsAsync(&targets, Duration::from_secs(1)));
    {
        let _entered = runtime.enter();
        // As in the single-probe fixture, no reactor turn has delivered first-socket readiness.
        assert!(
            attempt
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    drop(attempt);
    first.set_nonblocking(true).unwrap();
    next.set_nonblocking(true).unwrap();
    runtime.block_on(async {
        use tokio::io::AsyncReadExt;
        tokio::time::timeout(Duration::from_secs(2), async {
            let first = tokio::net::TcpListener::from_std(first).unwrap();
            let next = tokio::net::TcpListener::from_std(next).unwrap();
            let (mut socket, _) = first.accept().await.unwrap();
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
            assert!(
                tokio::time::timeout(Duration::from_millis(30), next.accept())
                    .await
                    .is_err()
            );
        })
        .await
        .unwrap();
    });
}

#[test]
fn blockingBatchPreservesOrderDuplicatesAndNativeFailures() {
    use unifinet::diagnostics::probeTcpTargets;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let live = listener.local_addr().unwrap();
    // shortcut: a just-closed local port can be reused; isolate fixtures if CI sees contention.
    let refused = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed = refused.local_addr().unwrap();
    drop(refused);
    let targets = [closed, live, live];
    let reports = probeTcpTargets(&targets, Duration::from_secs(1)).unwrap();
    assert_eq!(
        reports.iter().map(|row| row.target).collect::<Vec<_>>(),
        targets
    );
    assertRefusalOrDeadline(
        reports[0].connection.as_ref().unwrap_err(),
        reports[0].elapsed,
        Duration::from_secs(1),
    );
    for report in &reports[1..] {
        let (mut stream, peer) = listener.accept().unwrap();
        assert_eq!(report.connection.as_ref().unwrap(), &peer);
        stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        assert_eq!(std::io::Read::read(&mut stream, &mut [0; 1]).unwrap(), 0);
    }
}
#[test]
fn blockingBatchRejectsInvalidInputsBeforeAnyConnection() {
    use unifinet::diagnostics::probeTcpTargets;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    for targets in [Vec::new(), vec![target; 257]] {
        assert_eq!(
            probeTcpTargets(&targets, Duration::from_secs(1))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    for timeout in [Duration::ZERO, Duration::MAX] {
        assert_eq!(
            probeTcpTargets(&[target], timeout).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn wholeBatchDeadlinePreservesPartialEvidenceAndNeverStartsExpiredWork() {
    use std::time::Instant;
    use unifinet::diagnostics::probeTcpTargetsUntil;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let expired = Instant::now();
    let report = probeTcpTargetsUntil(&[target, target], Duration::from_secs(1), expired).unwrap();
    assert_eq!(report.plannedTargets, 2);
    assert!(report.reports.is_empty());
    assert!(report.deadlineReached);
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        probeTcpTargetsUntil(&[], Duration::from_secs(1), expired)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    listener.set_nonblocking(false).unwrap();
    let report = probeTcpTargetsUntil(
        &[target, target],
        Duration::from_secs(1),
        Instant::now() + Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(report.plannedTargets, 2);
    assert_eq!(report.reports.len(), 2);
    assert!(!report.deadlineReached);
    for result in report.reports {
        assert_eq!(result.target, target);
        let (mut stream, peer) = listener.accept().unwrap();
        assert_eq!(result.connection.unwrap(), peer);
        stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        assert_eq!(std::io::Read::read(&mut stream, &mut [0; 1]).unwrap(), 0);
    }
}

#[cfg(feature = "diagnosticsAsync")]
#[test]
fn asyncSharedDeadlineRetainsCompletedReports() {
    use std::time::Instant;
    use unifinet::diagnostics::probeTcpTargetsUntilAsync;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = listener.local_addr().unwrap();
            let expired = Instant::now();
            let report = probeTcpTargetsUntilAsync(&[target], Duration::from_secs(1), expired)
                .await
                .unwrap();
            assert_eq!(report.plannedTargets, 1);
            assert!(report.reports.is_empty());
            assert!(report.deadlineReached);
            assert_eq!(
                probeTcpTargetsUntilAsync(&[], Duration::from_secs(1), expired)
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
            assert!(
                tokio::time::timeout(Duration::from_millis(20), listener.accept())
                    .await
                    .is_err()
            );
            let report = probeTcpTargetsUntilAsync(
                &[target, target],
                Duration::from_secs(1),
                Instant::now() + Duration::from_secs(5),
            )
            .await
            .unwrap();
            assert_eq!(report.plannedTargets, 2);
            assert_eq!(report.reports.len(), 2);
            assert!(!report.deadlineReached);
            for row in report.reports {
                let (stream, peer) = listener.accept().await.unwrap();
                assert_eq!(row.target, target);
                assert_eq!(row.connection.unwrap(), peer);
                drop(stream);
            }
        });
}
