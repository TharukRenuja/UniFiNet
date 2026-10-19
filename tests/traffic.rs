#![cfg(feature = "trafficObserve")]
#![allow(non_snake_case)]
#[cfg(target_os = "linux")]
#[test]
fn publicObserverRejectsNonCgroupBeforeLoading() {
    let file = std::fs::File::open("/dev/null").unwrap();
    let result = unifinet::observe::traffic::openObservation(&file);
    assert!(matches!(result,Err(error) if error.kind()==std::io::ErrorKind::InvalidInput));
}
#[cfg(target_os = "linux")]
#[test]
fn nativeCounterHelperRejectsMissingSocketAndReportsMapFailure() {
    use std::os::unix::fs::DirBuilderExt;
    let folder = std::env::temp_dir().join(format!(
        "unifinet-counter-check-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&folder)
        .unwrap();
    let output = folder.join("check");
    let compiled = std::process::Command::new("clang")
        .args(["-O2", "-Wall", "-Wextra", "-Werror"])
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/counters.c"))
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let result = std::process::Command::new(&output).output();
    std::fs::remove_dir_all(&folder).unwrap();
    let result = result.unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}
#[cfg(not(target_os = "linux"))]
#[test]
fn unsupportedNativeCollectionIsExplicit() {
    let file = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
    let result = unifinet::observe::traffic::openObservation(&file);
    assert!(matches!(result,Err(error) if error.kind()==std::io::ErrorKind::Unsupported));
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "Explicit root-run dedicated cgroup only; never attach to the host root cgroup"]
fn dedicatedCgroupObservation() {
    use std::{
        fs,
        io::{Read, Write},
        net::TcpListener,
        os::unix::fs::MetadataExt,
    };
    assert_eq!(
        std::env::var("unifinetTrafficProof").as_deref(),
        Ok("dedicatedCgroup")
    );
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let path = std::path::PathBuf::from(
        std::env::var_os("unifinetTrafficScope").expect("Provide the dedicated cgroup path"),
    );
    let scope = fs::File::open(&path).unwrap();
    let nativeRoot = fs::metadata("/sys/fs/cgroup").unwrap();
    let metadata = scope.metadata().unwrap();
    assert_ne!(
        (metadata.dev(), metadata.ino()),
        (nativeRoot.dev(), nativeRoot.ino())
    );
    let members = fs::read_to_string(path.join("cgroup.procs"))
        .unwrap()
        .split_whitespace()
        .map(|value| value.parse::<u32>().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        members,
        vec![std::process::id()],
        "Only this proof process may belong to the cgroup"
    );
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_secs(30));
        std::process::exit(124);
    });
    let descriptorCount = || fs::read_dir("/proc/self/fd").unwrap().count();
    let before = descriptorCount();
    let session = unifinet::observe::traffic::openObservation(&scope).unwrap();
    assert!(session.readCounters(0, 0).is_err());
    assert!(session.readCounters(0, 16385).is_err());
    let mut peers = Vec::new();
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let listener = TcpListener::bind(address).unwrap();
        let target = listener.local_addr().unwrap();
        let receiver = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            peer.set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            peer.read_exact(&mut [0; 512]).unwrap();
            peer.write_all(&[42; 64]).unwrap();
        });
        let mut sender =
            std::net::TcpStream::connect_timeout(&target, std::time::Duration::from_secs(3))
                .unwrap();
        sender
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        sender.write_all(&[42; 512]).unwrap();
        sender.read_exact(&mut [0; 64]).unwrap();
        peers.push((sender.local_addr().unwrap(), target));
        drop(sender);
        receiver.join().unwrap();
    }
    let snapshot = session.readCounters(1, 16384).unwrap();
    assert!(!snapshot.truncated);
    assert_eq!(snapshot.context.byteBasis, "linuxCgroupSkbLengthV1");
    assert!(
        snapshot
            .records
            .iter()
            .any(|record| record.ownerPid == std::process::id()
                && record.processStartedNs > 0
                && record.identityState == "observed"
                && record.sentBytes > 0
                && record.receivedBytes > 0)
    );
    assert_eq!(snapshot.losses.missedCounterUpdates, 0);
    assert_eq!(snapshot.losses.missedOwners, 0);
    let flows = session.readFlows(1, 16384).unwrap();
    assert!(!flows.truncated);
    assert!(session.readFlows(1, 0).is_err());
    let requests = session.readRequestedPeers(1, 16384).unwrap();
    assert!(!requests.truncated);
    assert!(session.readRequestedPeers(1, 0).is_err());
    assert!(session.readRequestedPeers(1, 16385).is_err());
    for (_, remote) in &peers {
        assert!(
            requests
                .records
                .iter()
                .any(|record| record.destinationAddress == remote.ip()
                    && record.destinationPort == Some(remote.port())
                    && record.protocol == Some(unifinet::system::socketProtocol::tcp)
                    && record.operation
                        == unifinet::observe::traffic::peerOperation::connectAttempt
                    && record.requestCount > 0)
        );
    }
    for (local, remote) in peers {
        assert!(flows.records.iter().any(|record|record.localEndpoint.address==local.ip() && record.localEndpoint.port==local.port()
            && record.remoteEndpoint.address==remote.ip() && record.remoteEndpoint.port==remote.port()
            && record.sentBytes>0 && record.receivedBytes>0
            && matches!(record.identity,unifinet::observe::traffic::trafficIdentity::operation {processId,..} if processId==std::process::id())));
    }
    drop(session);
    assert_eq!(descriptorCount(), before);
}
