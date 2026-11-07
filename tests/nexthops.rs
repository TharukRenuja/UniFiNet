#![cfg(feature = "routeInfo")]
#![allow(non_snake_case)]
use std::{io, time::Duration};
use unifinet::system::nexthops::{listNextHopBuckets, listNextHopObjects};
#[test]
fn invalidBoundsFailBeforeNativeAccess() {
    for (timeout, limit) in [
        (Duration::ZERO, 1),
        (Duration::MAX, 1),
        (Duration::from_secs(1), 0),
        (Duration::from_secs(1), 16385),
    ] {
        assert_eq!(
            listNextHopObjects(timeout, limit).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
#[cfg(target_os = "linux")]
#[test]
fn nativeSnapshotsAndBoundedPages() {
    let snapshot = listNextHopObjects(Duration::from_secs(2), 16384).unwrap();
    assert_eq!(snapshot.provider, "linuxRtnetlinkNextHops");
    assert!(!snapshot.truncated);
    assert!(snapshot.records.iter().all(|row| row.id > 0));
    let limited = listNextHopObjects(Duration::from_secs(2), 1).unwrap();
    assert!(limited.records.len() <= 1);
    assert!(!limited.truncated || limited.records.len() == 1);
}
#[cfg(not(target_os = "linux"))]
#[test]
fn nativeInspectionIsExplicitlyUnsupported() {
    assert_eq!(
        listNextHopObjects(Duration::from_secs(1), 1)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}
#[cfg(target_os = "linux")]
#[test]
#[ignore = "Explicit disposable user/network namespace only; no host routing mutations"]
fn isolatedNativeObjectRoundtrip() {
    assert_eq!(
        std::env::var("unifinetNextHopProof").as_deref(),
        Ok("isolated")
    );
    let originalNet = std::env::var("unifinetNextHopOriginalNet").unwrap();
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net")
            .unwrap()
            .to_string_lossy(),
        originalNet
    );
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let map = std::fs::read_to_string("/proc/self/uid_map")
        .unwrap()
        .split_whitespace()
        .map(|value| value.parse::<u64>().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(map.len(), 3);
    assert_eq!(map[0], 0);
    assert!(map[1] > 0);
    assert_eq!(map[2], 1);
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(30));
        std::process::exit(124);
    });
    fn run(args: &[&str]) {
        let output = std::process::Command::new("ip")
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    #[cfg(feature = "topology")]
    let mut watcher = {
        let mut watcher = unifinet::system::topology::openNextHopWatcher().unwrap();
        assert!(watcher.readChanges(256).unwrap().resyncRequired);
        watcher
    };
    run(&["link", "set", "lo", "up"]);
    run(&["-4", "nexthop", "add", "id", "100", "dev", "lo"]);
    run(&["-4", "nexthop", "add", "id", "102", "dev", "lo"]);
    run(&["-6", "nexthop", "add", "id", "103", "dev", "lo"]);
    run(&["nexthop", "add", "id", "101", "blackhole"]);
    run(&[
        "nexthop",
        "add",
        "id",
        "200",
        "group",
        "100,5/102,2",
        "type",
        "mpath",
    ]);
    run(&[
        "link", "add", "proofa", "type", "veth", "peer", "name", "proofb",
    ]);
    run(&["link", "set", "proofa", "up"]);
    run(&["link", "set", "proofb", "up"]);
    let gatewayInterface = unsafe { libc::if_nametoindex(c"proofa".as_ptr()) };
    assert!(gatewayInterface > 0);
    for (flag, id, gateway) in [("-4", "104", "198.51.100.2"), ("-6", "105", "2001:db8::2")] {
        run(&[
            flag, "nexthop", "add", "id", id, "via", gateway, "dev", "proofa", "onlink",
        ]);
    }
    run(&[
        "nexthop",
        "add",
        "id",
        "201",
        "group",
        "100/102",
        "type",
        "resilient",
        "buckets",
        "8",
        "idle_timer",
        "60",
        "unbalanced_timer",
        "300",
    ]);
    run(&["route", "add", "192.0.2.0/24", "nhid", "200"]);
    let snapshot = listNextHopObjects(Duration::from_secs(2), 16384).unwrap();
    assert!(!snapshot.truncated);
    let get = |id| snapshot.records.iter().find(|row| row.id == id).unwrap();
    for (id, family) in [(100, 2), (102, 2), (103, 10)] {
        let row = get(id);
        assert_eq!(row.nativeFamily, family);
        assert_eq!(row.interfaceIndex, Some(1));
        assert!(row.gateway.is_none());
        assert!(row.members.is_empty());
        assert!(!row.blackhole);
    }
    assert!(get(101).blackhole);
    assert!(get(101).interfaceIndex.is_none());
    let group = get(200);
    assert_eq!(group.nativeFamily, 0);
    assert_eq!(group.groupType, Some(0));
    assert_eq!(group.members.len(), 2);
    for (member, id, weight) in [(&group.members[0], 100, 4), (&group.members[1], 102, 1)] {
        assert_eq!(member.id, id);
        assert_eq!(member.nativeWeightLow, weight);
        if group
            .nativeOperationFlags
            .is_some_and(|flags| flags & 0x80000000 != 0)
        {
            assert_eq!(member.nativeWeightHigh, 0);
            assert_eq!(member.nativeReserved, 0);
        }
    }
    for (id, gateway) in [(104, "198.51.100.2"), (105, "2001:db8::2")] {
        let row = get(id);
        assert_eq!(row.gateway, Some(gateway.parse().unwrap()));
        assert_eq!(row.interfaceIndex, Some(gatewayInterface));
        assert_ne!(row.nativeFlags & 4, 0);
    }
    let resilient = get(201);
    assert_eq!(resilient.groupType, Some(1));
    assert_eq!(
        resilient
            .members
            .iter()
            .map(|member| member.id)
            .collect::<Vec<_>>(),
        vec![100, 102]
    );
    assert!(!resilient.unhandledAttributes.contains(&12));
    let buckets = listNextHopBuckets(Duration::from_secs(2), 16384).unwrap();
    assert!(!buckets.truncated);
    let rows: Vec<_> = buckets
        .records
        .iter()
        .filter(|row| row.groupId == 201)
        .collect();
    assert_eq!(rows.len(), 8);
    let indices: std::collections::BTreeSet<_> = rows.iter().map(|row| row.index).collect();
    assert_eq!(indices, (0u16..8).collect());
    for row in rows {
        assert!([100, 102].contains(&row.nextHopId));
        assert!(row.idleTimeClockTicks.is_some());
    }
    let limited = listNextHopBuckets(Duration::from_secs(2), 1).unwrap();
    assert_eq!(limited.records.len(), 1);
    assert!(limited.truncated);
    let details = resilient.resilient.as_ref().unwrap();
    assert_eq!(details.bucketCount, Some(8));
    let clockTicks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    assert!(clockTicks > 0);
    let clockTicks = u32::try_from(clockTicks).unwrap();
    assert_eq!(details.idleTimerClockTicks, Some(60 * clockTicks));
    assert_eq!(details.unbalancedTimerClockTicks, Some(300 * clockTicks));
    assert!(details.unbalancedTimeClockTicks.is_some());
    assert!(details.unhandledAttributes.is_empty());
    let routes = unifinet::system::routes::listRoutes(
        unifinet::system::addressFamily::ipv4,
        Duration::from_secs(2),
        16384,
    )
    .unwrap();
    assert!(routes.records.iter().any(|row| row.nextHopId == Some(200)));
    let limited = listNextHopObjects(Duration::from_secs(2), 1).unwrap();
    assert_eq!(limited.records.len(), 1);
    assert!(limited.truncated);
    #[cfg(feature = "topology")]
    {
        use unifinet::system::topology::{topologyChangeKind, topologyDomain, topologyWatcher};
        fn waitFor(watcher: &mut topologyWatcher, kind: topologyChangeKind) {
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            loop {
                let batch = watcher.readChanges(256).unwrap();
                assert!(!batch.resyncRequired);
                if batch
                    .changes
                    .iter()
                    .any(|event| event.domain == topologyDomain::nextHop && event.kind == kind)
                {
                    return;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "Missing next-hop notification"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        waitFor(&mut watcher, topologyChangeKind::changed);
        run(&[
            "nexthop",
            "replace",
            "id",
            "200",
            "group",
            "100,2/102,7",
            "type",
            "mpath",
        ]);
        waitFor(&mut watcher, topologyChangeKind::changed);
        let changed = listNextHopObjects(Duration::from_secs(2), 16384).unwrap();
        let group = changed.records.iter().find(|row| row.id == 200).unwrap();
        assert_eq!(
            group
                .members
                .iter()
                .map(|member| (member.id, member.nativeWeightLow))
                .collect::<Vec<_>>(),
            vec![(100, 1), (102, 6)]
        );
        run(&["nexthop", "del", "id", "101"]);
        waitFor(&mut watcher, topologyChangeKind::removed);
    }
}

#[test]
fn referenceResolutionPreservesGraphAndMissingEvidence() {
    use unifinet::system::nexthops::{nextHopMember, nextHopObject, nextHopSnapshot};
    fn object(id: u32, members: &[u32]) -> nextHopObject {
        nextHopObject {
            id,
            nativeFamily: 0,
            nativeScope: 0,
            nativeProtocol: 0,
            nativeFlags: 0,
            interfaceIndex: None,
            gateway: None,
            blackhole: false,
            forwardingDatabase: false,
            groupType: Some(1),
            members: members
                .iter()
                .map(|id| nextHopMember {
                    id: *id,
                    nativeWeightLow: 7,
                    nativeWeightHigh: 2,
                    nativeReserved: 0,
                })
                .collect(),
            nativeOperationFlags: None,
            resilient: None,
            unhandledAttributes: vec![],
        }
    }
    let mut snapshot = nextHopSnapshot {
        provider: "fixture",
        records: vec![object(1, &[2, 3, 2]), object(2, &[1]), object(4, &[])],
        truncated: false,
    };
    let result = snapshot.resolve(1, 10).unwrap();
    assert_eq!(
        result.objects.iter().map(|row| row.id).collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert_eq!(result.missingIds, vec![3]);
    assert!(!result.truncated);
    assert_eq!(result.objects[0].members[0].nativeWeightHigh, 2);
    let result = snapshot.resolve(1, 1).unwrap();
    assert_eq!(result.objects.len(), 1);
    assert!(result.truncated);
    assert!(result.missingIds.is_empty());
    assert_eq!(snapshot.resolve(99, 10).unwrap().missingIds, vec![99]);
    snapshot.truncated = true;
    assert!(snapshot.resolve(4, 10).unwrap().truncated);
    for (id, limit) in [(0, 1), (1, 0), (1, 16385)] {
        assert!(snapshot.resolve(id, limit).is_err());
    }
    let mut invalid = snapshot.clone();
    invalid.records[0].members[0].id = 0;
    assert!(invalid.resolve(1, 10).is_err());
    invalid = snapshot.clone();
    invalid.records[0].id = 0;
    assert!(invalid.resolve(1, 10).is_err());
    invalid = snapshot.clone();
    invalid.records[0].members = vec![invalid.records[0].members[0].clone(); 65537];
    assert!(invalid.resolve(1, 10).is_err());
    invalid = snapshot.clone();
    invalid.records = vec![object(1, &[]); 16385];
    assert!(invalid.resolve(1, 10).is_err());
    snapshot.records.push(object(1, &[]));
    assert_eq!(
        snapshot.resolve(1, 10).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn bucketBoundsRejectBeforeNativeAccess() {
    for (timeout, limit) in [
        (Duration::ZERO, 1),
        (Duration::MAX, 1),
        (Duration::from_secs(1), 0),
        (Duration::from_secs(1), 16385),
    ] {
        assert_eq!(
            listNextHopBuckets(timeout, limit).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
#[cfg(target_os = "linux")]
#[test]
fn nativeBucketSnapshotIsBounded() {
    let snapshot = listNextHopBuckets(Duration::from_secs(2), 16384).unwrap();
    assert_eq!(snapshot.provider, "linuxRtnetlinkNextHopBuckets");
    assert!(snapshot.records.len() <= 16384);
}
#[cfg(not(target_os = "linux"))]
#[test]
fn bucketBackendIsExplicitlyUnsupported() {
    assert_eq!(
        listNextHopBuckets(Duration::from_secs(1), 1)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}
