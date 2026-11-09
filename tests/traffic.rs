#![cfg(feature = "trafficObserve")]
#![allow(non_snake_case)]
#[test]
fn systemScopeNeverFallsBackToCgroupObservation() {
    use unifinet::observe::traffic::{observationScope, openScopedObservation};
    #[cfg(not(windows))]
    assert!(
        matches!(unifinet::observe::traffic::openObservationStream(observationScope::system), Err(error) if error.kind() == std::io::ErrorKind::Unsupported)
    );
    let result = openScopedObservation(observationScope::system);
    assert!(matches!(result, Err(error) if error.kind() == std::io::ErrorKind::Unsupported));
}
#[cfg(target_os = "linux")]
#[test]
fn publicObserverRejectsNonCgroupBeforeLoading() {
    for path in [
        std::path::PathBuf::from("/dev/null"),
        std::env::current_exe().unwrap(),
        std::env::temp_dir(),
    ] {
        let file = std::fs::File::open(path).unwrap();
        let scoped = unifinet::observe::traffic::openScopedObservation(
            unifinet::observe::traffic::observationScope::linuxCgroup(&file),
        );
        assert!(matches!(scoped, Err(error) if error.kind() == std::io::ErrorKind::InvalidInput));
        let stream = unifinet::observe::traffic::openObservationStream(
            unifinet::observe::traffic::observationScope::linuxCgroup(&file),
        );
        assert!(matches!(stream, Err(error) if error.kind() == std::io::ErrorKind::InvalidInput));
        let result = unifinet::observe::executions::openExecutionObservation(&file);
        assert!(matches!(result,Err(error) if error.kind()==std::io::ErrorKind::InvalidInput));
        #[cfg(feature = "processInfo")]
        {
            let process = unifinet::system::processes::openProcess(std::process::id()).unwrap();
            let result =
                unifinet::observe::executions::openProcessExecutionObservation(&file, process);
            assert!(matches!(result,Err(error) if error.kind()==std::io::ErrorKind::InvalidInput));
        }
        let result = unifinet::observe::traffic::openObservation(&file);
        assert!(matches!(result,Err(error) if error.kind()==std::io::ErrorKind::InvalidInput));
    }
}
#[cfg(target_os = "linux")]
#[test]
fn nativeCounterHelperRejectsMissingSocketAndReportsMapFailure() {
    checkNativeHelper("counters");
}
#[cfg(target_os = "linux")]
#[test]
fn nativeExecHelperRetainsRepeatCountsAndStickyFailures() {
    checkNativeHelper("executions");
}
#[cfg(all(target_os = "linux", feature = "processInfo"))]
#[test]
fn nativePidfdCounterHelperPreservesUnknownAndStickyFailures() {
    checkNativeHelper("bindings");
}
#[cfg(target_os = "linux")]
#[test]
fn nativeIpv6ExtensionTraversalIsBounded() {
    checkNativeHelper("ipv6");
}
#[cfg(target_os = "linux")]
fn checkNativeHelper(source: &str) {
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
        .arg(format!("{}/tests/{source}.c", env!("CARGO_MANIFEST_DIR")))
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
    #[cfg(all(feature = "processInfo", any(windows, target_os = "macos")))]
    {
        let process = unifinet::system::processes::openProcess(std::process::id()).unwrap();
        let result = unifinet::observe::executions::openProcessExecutionObservation(&file, process);
        assert!(matches!(result,Err(error) if error.kind()==std::io::ErrorKind::Unsupported));
    }
    let result = unifinet::observe::executions::openExecutionObservation(&file);
    assert!(matches!(result,Err(error) if error.kind()==std::io::ErrorKind::Unsupported));
    let result = unifinet::observe::traffic::openObservation(&file);
    assert!(matches!(result,Err(error) if error.kind()==std::io::ErrorKind::Unsupported));
    let stream = unifinet::observe::traffic::openObservationStream(
        unifinet::observe::traffic::observationScope::linuxCgroup(&file),
    );
    assert!(matches!(stream, Err(error) if error.kind() == std::io::ErrorKind::Unsupported));
}

#[cfg(target_os = "linux")]
fn scopeText(scope: &std::fs::File, name: &std::ffi::CStr) -> std::io::Result<String> {
    use std::{
        io::Read,
        os::fd::{AsRawFd, FromRawFd},
    };
    // Anchor membership to the exact directory descriptor used for attachment.
    let descriptor = unsafe {
        libc::openat(
            scope.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if descriptor < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut input = unsafe { std::fs::File::from_raw_fd(descriptor) }.take(4097);
    let mut text = String::new();
    input.read_to_string(&mut text)?;
    if text.len() > 4096 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Proof scope input exceeds bound",
        ));
    }
    Ok(text)
}
#[cfg(target_os = "linux")]
fn scopeMembers(scope: &std::fs::File) -> std::io::Result<Vec<u32>> {
    scopeText(scope, c"cgroup.procs")?
        .split_whitespace()
        .map(|value| {
            value.parse().map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Invalid proof scope member",
                )
            })
        })
        .collect()
}
#[cfg(target_os = "linux")]
fn scopeHasNoDescendants(scope: &std::fs::File) -> std::io::Result<bool> {
    let invalid = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Invalid proof scope statistics",
        )
    };
    let mut counts = [None, None];
    for line in scopeText(scope, c"cgroup.stat")?.lines() {
        let mut fields = line.split_whitespace();
        let index = match fields.next() {
            Some("nr_descendants") => 0,
            Some("nr_dying_descendants") => 1,
            _ => continue,
        };
        let value = fields
            .next()
            .ok_or_else(invalid)?
            .parse::<u64>()
            .map_err(|_| invalid())?;
        if fields.next().is_some() || counts[index].replace(value).is_some() {
            return Err(invalid());
        }
    }
    let descendants = counts[0].ok_or_else(invalid)?;
    let dying = counts[1].ok_or_else(invalid)?;
    Ok(descendants == 0 && dying == 0)
}
#[cfg(target_os = "linux")]
#[test]
fn scopeMembershipPinsDirectoryAndRejectsInvalidInput() {
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, symlink},
    };
    let folder = std::env::temp_dir().join(format!(
        "unifinet-scope-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&folder).unwrap();
    let path = folder.join("scope");
    let original = folder.join("original");
    fs::create_dir(&path).unwrap();
    fs::write(path.join("cgroup.procs"), "123\n456\n").unwrap();
    let scope = fs::File::open(&path).unwrap();
    fs::rename(&path, &original).unwrap();
    fs::create_dir(&path).unwrap();
    fs::write(path.join("cgroup.procs"), "999\n").unwrap();
    assert_eq!(scopeMembers(&scope).unwrap(), vec![123, 456]);
    fs::write(original.join("cgroup.procs"), " ".repeat(4097)).unwrap();
    assert_eq!(
        scopeMembers(&scope).unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
    fs::write(original.join("cgroup.procs"), "invalid").unwrap();
    assert_eq!(
        scopeMembers(&scope).unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
    fs::remove_file(original.join("cgroup.procs")).unwrap();
    symlink(path.join("cgroup.procs"), original.join("cgroup.procs")).unwrap();
    assert_eq!(
        scopeMembers(&scope).unwrap_err().raw_os_error(),
        Some(libc::ELOOP)
    );
    for (text, expected) in [
        (
            "nr_descendants 0\nnr_dying_descendants 0\nfuture_field 1\n",
            true,
        ),
        ("nr_descendants 1\nnr_dying_descendants 0\n", false),
        ("nr_descendants 0\nnr_dying_descendants 1\n", false),
    ] {
        fs::write(original.join("cgroup.stat"), text).unwrap();
        assert_eq!(scopeHasNoDescendants(&scope).unwrap(), expected);
    }
    for text in [
        "nr_descendants 0",
        "nr_descendants 1",
        "nr_descendants 0\nnr_dying_descendants invalid",
        "nr_descendants 0 extra\nnr_dying_descendants 0",
        "nr_descendants 0\nnr_descendants 0\nnr_dying_descendants 0",
    ] {
        fs::write(original.join("cgroup.stat"), text).unwrap();
        assert!(scopeHasNoDescendants(&scope).is_err());
    }
    drop(scope);
    fs::remove_dir_all(&folder).unwrap();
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
    let members = scopeMembers(&scope).unwrap();
    assert!(
        members.as_slice() == [std::process::id()],
        "Only this proof process may belong to the cgroup"
    );
    // shortcut: snapshot only; use a trusted isolated runner until concurrent changes are prevented.
    assert!(
        scopeHasNoDescendants(&scope).unwrap(),
        "Proof scope must have no descendant cgroups"
    );
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_secs(30));
        std::process::exit(124);
    });
    let descriptorCount = || fs::read_dir("/proc/self/fd").unwrap().count();
    let before = descriptorCount();
    let beforeIds = proofBpfIds().unwrap();
    let (session, processor) = unifinet::observe::traffic::openObservationStream(
        unifinet::observe::traffic::observationScope::linuxCgroup(&scope),
    )
    .unwrap();
    assert!(processor.is_none());
    let activeIds = proofBpfIds().unwrap();
    let ownedIds: [Vec<u32>; 3] = std::array::from_fn(|kind| {
        activeIds[kind]
            .difference(&beforeIds[kind])
            .copied()
            .collect()
    });
    assert!(
        ownedIds[0].len() >= 8 && ownedIds[1].len() >= 7 && ownedIds[2].len() >= 8,
        "Missing kernel object identity evidence"
    );
    println!(
        "{}",
        serde_json::json!({"phase":"collectorObjects", "programIds":ownedIds[0], "mapIds":ownedIds[1], "linkIds":ownedIds[2]})
    );
    std::io::stdout().flush().unwrap();
    if std::env::var("unifinetTrafficHold").as_deref() == Ok("crashCheckpoint") {
        loop {
            std::thread::park();
        }
    }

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
    // Fixture-only CAP_NET_RAW requirement for IPv6 options; not a collector capability.
    let udpSender = std::net::UdpSocket::bind("[::1]:0").unwrap();
    let udpReceiver = std::net::UdpSocket::bind("[::1]:0").unwrap();
    let destinationOptions = [0u8, 0, 1, 4, 0, 0, 0, 0];
    for socket in [&udpSender, &udpReceiver] {
        use std::os::fd::AsRawFd;
        let status = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_DSTOPTS,
                destinationOptions.as_ptr().cast(),
                destinationOptions.len() as libc::socklen_t,
            )
        };
        if status != 0 {
            panic!(
                "IPv6 fixture option rejected: {}",
                std::io::Error::last_os_error()
            );
        }
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
    }
    let udpLocal = udpSender.local_addr().unwrap();
    let udpRemote = udpReceiver.local_addr().unwrap();
    udpSender.send_to(&[42; 32], udpRemote).unwrap();
    let (count, source) = udpReceiver.recv_from(&mut [0; 32]).unwrap();
    assert_eq!(count, 32);
    assert_eq!(source, udpLocal);
    udpReceiver.send_to(&[42; 16], source).unwrap();
    assert_eq!(udpSender.recv_from(&mut [0; 16]).unwrap(), (16, udpRemote));
    drop(udpSender);
    drop(udpReceiver);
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
    let flows = match session.readFlowData(1, 16384).unwrap() {
        unifinet::observe::traffic::flowReadout::cumulative(snapshot) => snapshot,
        _ => panic!("Expected cumulative Linux flow measurements"),
    };
    assert!(!flows.truncated);
    assert!(session.readFlows(1, 0).is_err());
    assert!(session.readFlowData(1, 0).is_err());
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
    assert!(flows.records.iter().any(|record| record.protocol == unifinet::system::socketProtocol::udp
        && record.localEndpoint.address == udpLocal.ip() && record.localEndpoint.port == udpLocal.port()
        && record.remoteEndpoint.address == udpRemote.ip() && record.remoteEndpoint.port == udpRemote.port()
        && record.sentBytes > 0 && record.receivedBytes > 0
        && matches!(record.identity, unifinet::observe::traffic::trafficIdentity::operation {processId, ..} if processId == std::process::id())));
    assert!(session.closeWithLosses().unwrap().is_none());
    assert!(
        proofBpfIds().unwrap() == beforeIds,
        "Owned BPF descriptors remain after close"
    );
    assert_eq!(descriptorCount(), before);
}

#[cfg(all(feature = "macosFilter", not(target_os = "macos")))]
#[test]
fn providerScopeNeverOpensAnotherNativeSource() {
    use unifinet::observe::traffic::{
        observationScope, openObservationStream, openScopedObservation,
    };
    for capacity in [0, 1, 16_384, 16_385] {
        assert!(
            matches!(openScopedObservation(observationScope::macosProvider {capacity}), Err(error) if error.kind() == std::io::ErrorKind::Unsupported)
        );
        assert!(
            matches!(openObservationStream(observationScope::macosProvider {capacity}), Err(error) if error.kind() == std::io::ErrorKind::Unsupported)
        );
    }
}

#[cfg(all(feature = "macosFilter", target_os = "macos"))]
#[test]
fn providerScopeRequiresRegistrationInThisProcess() {
    use unifinet::observe::traffic::{observationScope, openObservationStream};
    assert!(
        matches!(openObservationStream(observationScope::macosProvider {capacity: 32}), Err(error) if error.kind() == std::io::ErrorKind::NotConnected)
    );
}

#[cfg(all(feature = "macosFilter", not(target_os = "macos")))]
#[test]
fn periodicProviderScopeNeverFallsBackToAnotherSource() {
    use unifinet::observe::{
        reports::macosReportFrequency,
        traffic::{observationScope, openObservationStream},
    };
    for frequency in [
        macosReportFrequency::low,
        macosReportFrequency::medium,
        macosReportFrequency::high,
    ] {
        assert!(
            matches!(openObservationStream(observationScope::macosPeriodicReports {capacity: 32, frequency}), Err(error) if error.kind() == std::io::ErrorKind::Unsupported)
        );
    }
}

#[cfg(all(
    feature = "macosFilter",
    feature = "macosXpc",
    not(target_os = "macos")
))]
#[test]
fn remoteMacosScopeNeverFallsBackToLocalCollection() {
    use unifinet::{
        observe::traffic::{observationScope, openObservationStream},
        protocols::xpc::{macosXpcScope, newMacosXpcIdentity},
    };
    let peer = newMacosXpcIdentity("AB12CD34EF", "org.unifinet.fixture").unwrap();
    for namespace in [macosXpcScope::user, macosXpcScope::system] {
        let result = openObservationStream(observationScope::macosService {
            service: "org.unifinet.fixture",
            namespace,
            peer: &peer,
            timeout: std::time::Duration::from_secs(5),
        });
        assert!(matches!(result, Err(error) if error.kind() == std::io::ErrorKind::Unsupported));
    }
}

#[cfg(target_os = "linux")]
fn proofBpfId(text: &str) -> std::io::Result<Option<(usize, u32)>> {
    let mut ids = [None; 3];
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let kind = match key {
            "prog_id" => 0,
            "map_id" => 1,
            "link_id" => 2,
            _ => continue,
        };
        let value = value
            .trim()
            .parse::<u32>()
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
        if value == 0 || ids[kind].replace(value).is_some() {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
    }
    // Link fdinfo also contains its program ID; classify the descriptor itself first.
    Ok([2, 1, 0]
        .into_iter()
        .find_map(|kind| ids[kind].map(|id| (kind, id))))
}
#[cfg(target_os = "linux")]
fn proofBpfIds() -> std::io::Result<[std::collections::BTreeSet<u32>; 3]> {
    use std::io::Read;
    let mut ids = std::array::from_fn(|_| std::collections::BTreeSet::new());
    for (index, entry) in std::fs::read_dir("/proc/self/fdinfo")?.enumerate() {
        if index >= 4096 {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        let entry = entry?;
        let file = match std::fs::File::open(entry.path()) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let mut text = String::new();
        file.take(65537).read_to_string(&mut text)?;
        if text.len() > 65536 {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        if let Some((kind, id)) = proofBpfId(&text)? {
            ids[kind].insert(id);
        }
    }
    Ok(ids)
}
#[cfg(target_os = "linux")]
#[test]
fn proofBpfIdentityParsingDoesNotConfuseLinkAndProgram() {
    assert_eq!(proofBpfId("pos:\t0\nflags:\t02000002\n").unwrap(), None);
    assert_eq!(
        proofBpfId("prog_id:\t42\nlink_id:\t7\n").unwrap(),
        Some((2, 7))
    );
    assert_eq!(proofBpfId("map_id:\t9\n").unwrap(), Some((1, 9)));
    assert_eq!(proofBpfId("prog_id:\t42\n").unwrap(), Some((0, 42)));
    for text in [
        "prog_id:0",
        "map_id:-1",
        "link_id:4294967296",
        "prog_id:1\nprog_id:2",
        "link_id:bad",
    ] {
        assert!(proofBpfId(text).is_err());
    }
    // This reads only the test process's descriptors; it never loads or enumerates host BPF objects.
    proofBpfIds().unwrap();
}

#[cfg(target_os = "linux")]
fn proofCleanupIds(text: &str) -> std::io::Result<[Vec<u32>; 3]> {
    let invalid = || std::io::Error::from(std::io::ErrorKind::InvalidData);
    if text.len() > 65536 {
        return Err(invalid());
    }
    let value: serde_json::Value = serde_json::from_str(text).map_err(|_| invalid())?;
    let object = value.as_object().ok_or_else(invalid)?;
    if object.len() != 4 || value["phase"] != "collectorObjects" {
        return Err(invalid());
    }
    let mut result: [Vec<u32>; 3] = std::array::from_fn(|_| Vec::new());
    for (kind, (key, minimum)) in [("programIds", 8), ("mapIds", 7), ("linkIds", 8)]
        .into_iter()
        .enumerate()
    {
        let values = value[key].as_array().ok_or_else(invalid)?;
        if !(minimum..=64).contains(&values.len()) {
            return Err(invalid());
        }
        for value in values {
            let id = u32::try_from(value.as_u64().ok_or_else(invalid)?).map_err(|_| invalid())?;
            if id == 0 || result[kind].contains(&id) {
                return Err(invalid());
            }
            result[kind].push(id);
        }
    }
    Ok(result)
}
#[cfg(target_os = "linux")]
fn proofBpfAbsentResult(result: i32) -> std::io::Result<bool> {
    use std::os::fd::{FromRawFd, OwnedFd};
    if result >= 0 {
        drop(unsafe { OwnedFd::from_raw_fd(result) });
        Ok(false)
    } else if result == -libc::ENOENT {
        Ok(true)
    } else {
        Err(std::io::Error::from_raw_os_error(result.saturating_neg()))
    }
}
#[cfg(target_os = "linux")]
#[test]
#[ignore = "Protected native runner only: independently checks previously captured BPF IDs"]
fn collectorObjectsAbsent() {
    assert_eq!(unsafe { libc::geteuid() }, 0);
    assert_eq!(
        std::env::var("unifinetTrafficProof").as_deref(),
        Ok("cleanupObjects")
    );
    let ids = proofCleanupIds(
        &std::env::var("unifinetTrafficObjects")
            .expect("Provide the captured collectorObjects record"),
    )
    .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        let mut absent = true;
        for (kind, values) in ids.iter().enumerate() {
            for id in values {
                let result = unsafe {
                    match kind {
                        0 => libbpf_rs::libbpf_sys::bpf_prog_get_fd_by_id(*id),
                        1 => libbpf_rs::libbpf_sys::bpf_map_get_fd_by_id(*id),
                        _ => libbpf_rs::libbpf_sys::bpf_link_get_fd_by_id(*id),
                    }
                };
                absent &= proofBpfAbsentResult(result)
                    .expect("Kernel object absence could not be verified");
            }
        }
        if absent {
            println!("{{\"phase\":\"collectorCleanup\",\"state\":\"absent\"}}");
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "Captured kernel object IDs remain present"
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}
#[cfg(target_os = "linux")]
#[test]
fn cleanupEvidenceRejectsEmptyOrInvalidIdsAndNativeErrors() {
    let record = serde_json::json!({"phase":"collectorObjects", "programIds":(1..=8).collect::<Vec<_>>(), "mapIds":(1..=7).collect::<Vec<_>>(), "linkIds":(1..=8).collect::<Vec<_>>()});
    assert_eq!(proofCleanupIds(&record.to_string()).unwrap()[1].len(), 7);
    for key in ["programIds", "mapIds", "linkIds"] {
        for invalid in [
            serde_json::json!([]),
            serde_json::json!(vec![0; 8]),
            serde_json::json!(vec![1; 8]),
        ] {
            let mut changed = record.clone();
            changed[key] = invalid;
            assert!(proofCleanupIds(&changed.to_string()).is_err());
        }
    }
    assert!(proofCleanupIds(&" ".repeat(65537)).is_err());
    assert!(proofCleanupIds("{}").is_err());
    assert!(proofBpfAbsentResult(-libc::ENOENT).unwrap());
    for code in [libc::EPERM, libc::EACCES, libc::EINVAL, libc::ENOSYS] {
        assert_eq!(
            proofBpfAbsentResult(-code).unwrap_err().raw_os_error(),
            Some(code)
        );
    }
    use std::os::fd::IntoRawFd;
    let descriptor = std::fs::File::open("/dev/null").unwrap().into_raw_fd();
    assert!(!proofBpfAbsentResult(descriptor).unwrap());
    assert_eq!(unsafe { libc::fcntl(descriptor, libc::F_GETFD) }, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EBADF)
    );
}
