//! Opt-in signed cross-process fixture. Synthetic reports only; no filter/capture activation.
#![allow(non_snake_case)]
use super::*;
use std::{
    fs,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::Duration,
};
fn config() -> (PathBuf, String, String, String) {
    assert_ne!(
        unsafe { libc::geteuid() },
        0,
        "Run the signed fixture as an ordinary GUI user"
    );
    let folder = PathBuf::from(std::env::var("unifinetXpcFolder").expect("signed runner required"));
    let metadata = fs::symlink_metadata(&folder).unwrap();
    assert!(folder.is_absolute() && metadata.is_dir() && !metadata.file_type().is_symlink());
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    assert_eq!(metadata.mode() & 0o077, 0, "Fixture folder must be private");
    let service = std::env::var("unifinetXpcService").unwrap();
    let team = std::env::var("unifinetXpcTeam").unwrap();
    let mode = std::env::var("unifinetXpcMode").unwrap();
    assert!(["allowed", "ungranted", "wrongClient", "wrongServer"].contains(&mode.as_str()));
    (folder, service, team, mode)
}
fn publish(folder: &Path, name: &str, value: serde_json::Value) {
    let temporary = folder.join(format!("{name}.part"));
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .unwrap();
    serde_json::to_writer(&file, &value).unwrap();
    file.sync_all().unwrap();
    fs::rename(temporary, folder.join(name)).unwrap();
}
#[test]
#[ignore = "requires the explicit signed macOS runner"]
fn signedServerRole() {
    objc2::rc::autoreleasepool(|_| {
        let (folder, service, team, mode) = config();
        let source = Arc::new(crate::observe::reports::macosFilterReports::new(4, None).unwrap());
        for _ in 0..3 {
            source.push(crate::observe::reports::macosFlowReport {
                event: 3,
                action: 1,
                flowId: None,
                appIdentifier: None,
                processes: None,
                direction: None,
                socketFamily: None,
                socketType: None,
                socketProtocol: None,
                localEndpoint: None,
                remoteEndpoint: None,
                nativeByteCounts: Some((17, 23)),
            });
        }
        let access = Arc::new(crate::observe::access::newMacosReportAccess(source.clone()));
        access
            .replaceReaders(1, &[unsafe { libc::geteuid() }])
            .unwrap();
        let peer =
            crate::protocols::xpc::newMacosXpcIdentity(&team, "org.unifinet.proof.client").unwrap();
        let mut server = newMacosReportServer(&service, &peer, access.clone()).unwrap();
        let weak = Arc::downgrade(&server.state);
        publish(
            &folder,
            "ready.json",
            serde_json::json!({"processId": std::process::id()}),
        );
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut revision = 1;
        while !folder.join("stop").exists() && Instant::now() < deadline {
            if mode == "ungranted" && revision == 1 && folder.join("revoke").exists() {
                access.replaceReaders(2, &[]).unwrap();
                revision = 2;
                publish(&folder, "revoked.json", serde_json::json!({"revision": 2}));
            }
            if mode == "ungranted" && revision == 2 && folder.join("restore").exists() {
                access
                    .replaceReaders(3, &[unsafe { libc::geteuid() }])
                    .unwrap();
                revision = 3;
                publish(&folder, "restored.json", serde_json::json!({"revision": 3}));
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(
            folder.join("stop").exists(),
            "Signed runner did not stop the fixture before its deadline"
        );
        server.close();
        assert!(server.state.pool.lock().unwrap().peers.is_empty());
        assert!(server.state.closed.load(Ordering::Acquire));
        drop(server);
        let deadline = Instant::now() + Duration::from_secs(3);
        while weak.upgrade().is_some() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            weak.upgrade().is_none(),
            "Rust server state remains retained after shutdown"
        );
        let remaining = source.drain(4).unwrap().len();
        publish(
            &folder,
            "server.json",
            serde_json::json!({"state": "passed", "mode": mode, "remainingReports": remaining, "rustStateReleased": true}),
        );
    });
}
#[test]
#[ignore = "requires the explicit signed macOS runner"]
fn signedClientRole() {
    objc2::rc::autoreleasepool(|_| {
        use crate::observe::traffic::{
            flowReadout, observationScope, openObservationStream, providerLosses,
        };
        let (folder, service, team, mode) = config();
        let stage = std::env::var("unifinetXpcStage").unwrap();
        let resultName = match stage.as_str() {
            "baseline" => "baseline.json",
            "probe" => "client.json",
            "control" => "control.json",
            _ => panic!("Invalid fixture stage"),
        };
        let revision = if std::env::var("unifinetXpcRestored").as_deref() == Ok("1") {
            3
        } else {
            1
        };
        let expected = if mode == "wrongServer" {
            "org.unifinet.proof.other"
        } else {
            "org.unifinet.proof.server"
        };
        let peer = crate::protocols::xpc::newMacosXpcIdentity(&team, expected).unwrap();
        let (session, processor) = openObservationStream(observationScope::macosService {
            service: &service,
            namespace: crate::protocols::xpc::macosXpcScope::user,
            peer: &peer,
            timeout: Duration::from_secs(5),
        })
        .unwrap();
        assert!(processor.is_none());
        assert!(matches!(
            session.readLosses().unwrap(),
            providerLosses::macosRemoteFilter {
                droppedReports: None,
                grantRevision: None,
                failedRequests: 0,
                ..
            }
        ));
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            assert!(
                Instant::now() < deadline,
                "No explicit native result before fixture deadline"
            );
            match session.readFlowData(0, 1) {
                Ok(flowReadout::macosRemoteReports { page }) => {
                    assert_eq!(mode, "allowed", "A denied peer received a page");
                    assert_eq!(page.grantRevision, revision);
                    assert_eq!(page.droppedReports, 0);
                    assert_eq!(page.nativeReportsLost, None);
                    assert_eq!(page.reports.len(), 1);
                    assert_eq!(page.reports[0].nativeByteCounts, Some((17, 23)));
                    let losses = session.closeWithLosses().unwrap().unwrap();
                    assert!(matches!(
                        losses,
                        providerLosses::macosRemoteFilter {
                            droppedReports: Some(0),
                            grantRevision: Some(value),
                            failedRequests: 0,
                            ..
                        } if value == revision
                    ));
                    break;
                }
                Ok(_) => panic!("Remote reports changed measurement kind"),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                Err(error) => {
                    assert_ne!(mode, "allowed", "Positive signed transfer failed");
                    assert!(
                        matches!(
                            error.kind(),
                            io::ErrorKind::ConnectionAborted
                                | io::ErrorKind::PermissionDenied
                                | io::ErrorKind::NotConnected
                                | io::ErrorKind::BrokenPipe
                        ),
                        "A timeout/unrelated error is not authorization denial evidence"
                    );
                    assert!(matches!(
                        session.readLosses().unwrap(),
                        providerLosses::macosRemoteFilter {
                            droppedReports: None,
                            grantRevision: None,
                            ..
                        }
                    ));
                    session.close().unwrap();
                    break;
                }
            }
        }
        publish(
            &folder,
            resultName,
            serde_json::json!({"state": "passed", "mode": mode}),
        );
    });
}
