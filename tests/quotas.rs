#![cfg(all(feature = "firewall", target_os = "linux"))]
#![allow(non_snake_case)]
use std::{net::UdpSocket, time::Duration};
use unifinet::{
    control::firewall::{createTransientBlocker, endpointBlock, endpointQuota},
    system::socketProtocol,
};
#[test]
#[ignore = "Fresh mapped-user/network namespace only"]
fn isolatedQuota() {
    assert_eq!(
        std::env::var("unifinetQuotaProof").as_deref(),
        Ok("isolated")
    );
    requireNamespace();
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(15));
        std::process::exit(124);
    });
    assert!(
        std::process::Command::new("ip")
            .args(["link", "set", "lo", "up"])
            .status()
            .unwrap()
            .success()
    );
    {
        use std::{
            io::{BufRead, BufReader},
            process::{Command, Stdio},
        };
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.connect(receiver.local_addr().unwrap()).unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["quotaChild", "--exact", "--ignored", "--nocapture"])
            .env(
                "unifinetQuotaPort",
                receiver.local_addr().unwrap().port().to_string(),
            )
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap());
        loop {
            let mut line = String::new();
            assert_ne!(
                output.read_line(&mut line).unwrap(),
                0,
                "Quota child exited before readiness"
            );
            if line.contains("quotaReady") {
                break;
            }
        }
        match sender.send(&[1; 100]) {
            Ok(n) => assert_eq!(n, 100),
            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied),
        }
        let mut bytes = [0; 256];
        assert!(receiver.recv(&mut bytes).is_err());
        child.kill().unwrap();
        let status = child.wait().unwrap();
        assert!(!status.success());
        sender.send(&[2; 100]).unwrap();
        assert_eq!(
            receiver.recv(&mut bytes).unwrap(),
            100,
            "Killed owner's quota must release"
        );
    }
    {
        use unifinet::control::firewall::subnetBlock;
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.connect(receiver.local_addr().unwrap()).unwrap();
        let rule = subnetBlock {
            network: receiver.local_addr().unwrap().ip(),
            prefixLength: 32,
            port: receiver.local_addr().unwrap().port(),
            protocol: socketProtocol::udp,
        };
        let mut controller = createTransientBlocker().unwrap();
        let mut bytes = [0; 256];
        controller
            .replaceForLinuxSocketUid(1, std::slice::from_ref(&rule))
            .unwrap();
        sender.send(&[1; 100]).unwrap();
        assert_eq!(receiver.recv(&mut bytes).unwrap(), 100);
        controller.replaceForLinuxSocketUid(0, &[rule]).unwrap();
        match sender.send(&[2; 100]) {
            Ok(n) => assert_eq!(n, 100),
            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied),
        }
        let error = receiver.recv(&mut bytes).unwrap_err();
        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ));
        controller.replaceForLinuxSocketUid(0, &[]).unwrap();
        sender.send(&[3; 100]).unwrap();
        assert_eq!(receiver.recv(&mut bytes).unwrap(), 100);
    }
    for (bind, address, budget) in [("127.0.0.1:0", "127.0.0.1", 256), ("[::1]:0", "::1", 296)] {
        let receiver = UdpSocket::bind(bind).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let sender = UdpSocket::bind(bind).unwrap();
        sender.connect(receiver.local_addr().unwrap()).unwrap();
        let mut controller = createTransientBlocker().unwrap();
        let rule = endpointQuota {
            endpoint: endpointBlock {
                address: address.parse().unwrap(),
                port: receiver.local_addr().unwrap().port(),
                protocol: socketProtocol::udp,
            },
            budgetBytes: budget,
        };
        controller
            .replaceQuotas(std::slice::from_ref(&rule))
            .unwrap();
        let mut bytes = [0u8; 256];
        // 100-byte payload plus native IPv4/UDP28 or IPv6/UDP48 bytes.
        sender.send(&[1; 100]).unwrap();
        assert_eq!(receiver.recv(&mut bytes).unwrap(), 100);
        sender.send(&[2; 100]).unwrap();
        assert_eq!(
            receiver.recv(&mut bytes).unwrap(),
            100,
            "Current host permits exact-boundary packet"
        );
        match sender.send(&[3; 100]) {
            Ok(n) => assert_eq!(n, 100),
            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied),
        };
        assert!(receiver.recv(&mut bytes).is_err());
        assert!(
            controller
                .replaceQuotas(&[endpointQuota {
                    budgetBytes: 0,
                    ..rule.clone()
                }])
                .is_err()
        );
        match sender.send(&[4; 100]) {
            Ok(n) => assert_eq!(n, 100),
            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied),
        };
        assert!(
            receiver.recv(&mut bytes).is_err(),
            "Invalid replacement must preserve exhausted policy"
        );
        let unrelated = UdpSocket::bind(bind).unwrap();
        unrelated
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        sender
            .send_to(&[9; 100], unrelated.local_addr().unwrap())
            .unwrap();
        assert_eq!(unrelated.recv(&mut bytes).unwrap(), 100);
        controller.replaceQuotas(&[rule]).unwrap();
        sender.send(&[5; 100]).unwrap();
        assert_eq!(receiver.recv(&mut bytes).unwrap(), 100);
        drop(controller);
        sender.send(&[6; 100]).unwrap();
        assert_eq!(receiver.recv(&mut bytes).unwrap(), 100);
    }
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        use std::{
            io::{Read, Write},
            net::{TcpListener, TcpStream},
        };
        let listener = TcpListener::bind(bind).unwrap();
        let mut sender = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut receiver, _) = listener.accept().unwrap();
        let mut controller = createTransientBlocker().unwrap();
        controller
            .replaceQuotas(&[endpointQuota {
                endpoint: endpointBlock {
                    address: listener.local_addr().unwrap().ip(),
                    port: listener.local_addr().unwrap().port(),
                    protocol: socketProtocol::tcp,
                },
                budgetBytes: 1,
            }])
            .unwrap();
        sender.write_all(&[17; 64]).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let mut bytes = [0u8; 64];
        let error = receiver.read(&mut bytes).unwrap_err();
        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ));
        drop(controller);
        receiver
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        receiver.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, [17; 64]);
    }
}

fn requireNamespace() {
    let mapping = std::fs::read_to_string("/proc/self/uid_map")
        .unwrap()
        .split_whitespace()
        .map(|v| v.parse::<u64>().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(mapping.len(), 3);
    assert_eq!(mapping[0], 0);
    assert!(mapping[1] > 0);
    assert_eq!(mapping[2], 1);
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net").unwrap(),
        std::path::PathBuf::from(std::env::var("unifinetQuotaOriginalNet").unwrap())
    );
}

#[test]
#[ignore = "Internal child invoked only by isolated parent"]
fn quotaChild() {
    requireNamespace();
    assert_eq!(
        std::env::var("unifinetQuotaProof").as_deref(),
        Ok("isolated")
    );
    let port = std::env::var("unifinetQuotaPort")
        .unwrap()
        .parse::<u16>()
        .unwrap();
    let mut controller = createTransientBlocker().unwrap();
    let quota = endpointQuota {
        endpoint: endpointBlock {
            address: std::env::var("unifinetQuotaAddress")
                .unwrap_or_else(|_| "127.0.0.1".into())
                .parse()
                .unwrap(),
            port,
            protocol: socketProtocol::udp,
        },
        budgetBytes: 1,
    };
    if std::env::var("unifinetQuotaLease").as_deref() == Ok("yes") {
        let ledger =
            unifinet::control::quotaLedger::quotaLedger::new([1; 16], 1, &[quota]).unwrap();
        let (_, lease) = ledger.reserve(0, 1).unwrap();
        controller.replaceLease(&lease).unwrap();
    } else {
        controller.replaceQuotas(&[quota]).unwrap();
    }
    use std::io::Write;
    println!("quotaReady");
    std::io::stdout().flush().unwrap();
    std::thread::sleep(Duration::from_secs(30));
    drop(controller);
}

#[test]
#[ignore = "Fresh mapped-user/network namespace only; bounded quota readback"]
fn isolatedQuotaReadback() {
    requireNamespace();
    assert_eq!(
        std::env::var("unifinetQuotaProof").as_deref(),
        Ok("isolated")
    );
    assert!(
        std::process::Command::new("ip")
            .args(["link", "set", "lo", "up"])
            .status()
            .unwrap()
            .success()
    );
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        let receiver = UdpSocket::bind(bind).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let sender = UdpSocket::bind(bind).unwrap();
        let endpoint = endpointBlock {
            address: receiver.local_addr().unwrap().ip(),
            port: receiver.local_addr().unwrap().port(),
            protocol: socketProtocol::udp,
        };
        let quota = endpointQuota {
            endpoint: endpoint.clone(),
            budgetBytes: 2048,
        };
        let mut controller = createTransientBlocker().unwrap();
        assert!(controller.listQuotas().unwrap().is_empty());
        controller
            .replaceQuotas(std::slice::from_ref(&quota))
            .unwrap();
        let before = controller.listQuotas().unwrap();
        assert_eq!(before.len(), 1);
        assert_eq!(before[0].endpoint, endpoint);
        assert_eq!(before[0].budgetBytes, 2048);
        assert_eq!(before[0].usedBytes, 0);
        sender
            .send_to(&[1; 100], receiver.local_addr().unwrap())
            .unwrap();
        let mut bytes = [0; 256];
        assert_eq!(receiver.recv(&mut bytes).unwrap(), 100);
        let after = controller.listQuotas().unwrap();
        assert_eq!(after[0].budgetBytes, 2048);
        assert!(after[0].usedBytes >= 100);
        use unifinet::control::quotaRecord::{quotaCheckpoint, quotaContinuity};
        let checkpoint = quotaCheckpoint::new(1, &after, quotaContinuity::continuous).unwrap();
        let restored = quotaCheckpoint::decode(&checkpoint.encode()).unwrap();
        assert_eq!(restored.rows(), after);
        assert_eq!(
            restored.remainingAllowance(0).unwrap(),
            Some(2048u64.saturating_sub(after[0].usedBytes))
        );
        let gap = quotaCheckpoint::new(2, &after, quotaContinuity::gap).unwrap();
        assert_eq!(gap.remainingAllowance(0).unwrap(), None);

        assert!(
            controller
                .replaceQuotas(&[endpointQuota {
                    budgetBytes: 0,
                    ..quota.clone()
                }])
                .is_err()
        );
        assert_eq!(
            controller.listQuotas().unwrap()[0].usedBytes,
            after[0].usedBytes
        );
        match sender.send_to(&[3; 3000], receiver.local_addr().unwrap()) {
            Ok(count) => assert_eq!(count, 3000),
            Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied),
        }
        assert!(receiver.recv(&mut bytes).is_err());
        assert_eq!(
            controller.listQuotas().unwrap()[0].usedBytes,
            2048,
            "Native exhausted usage saturates at the budget, not total attempted traffic"
        );
        controller.replaceQuotas(&[quota]).unwrap();
        assert_eq!(controller.listQuotas().unwrap()[0].usedBytes, 0);
        controller.replace(&[endpoint]).unwrap();
        assert_eq!(
            controller.listQuotas().unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        controller.replace(&[]).unwrap();
        assert!(controller.listQuotas().unwrap().is_empty());

        use unifinet::control::quotaLedger::quotaLedger;
        let zero = UdpSocket::bind(bind).unwrap();
        zero.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let rows = [receiver.local_addr().unwrap(), zero.local_addr().unwrap()].map(|address| {
            endpointQuota {
                endpoint: endpointBlock {
                    address: address.ip(),
                    port: address.port(),
                    protocol: socketProtocol::udp,
                },
                budgetBytes: 4096,
            }
        });
        let (_, lease) = quotaLedger::new([1; 16], 1, &rows)
            .unwrap()
            .reserve(0, 1024)
            .unwrap();
        controller.replaceLease(&lease).unwrap();
        sender
            .send_to(&[1; 100], receiver.local_addr().unwrap())
            .unwrap();
        assert_eq!(receiver.recv(&mut bytes).unwrap(), 100);
        for (address, count) in [
            (zero.local_addr().unwrap(), 100),
            (receiver.local_addr().unwrap(), 2000),
        ] {
            match sender.send_to(&vec![2; count], address) {
                Ok(sent) => assert_eq!(sent, count),
                Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied),
            }
        }
        assert!(zero.recv(&mut bytes).is_err());
        assert!(receiver.recv(&mut bytes).is_err());
        assert_eq!(
            controller.listQuotas().unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        controller.replace(&[]).unwrap();
        sender
            .send_to(&[3; 100], zero.local_addr().unwrap())
            .unwrap();
        assert_eq!(zero.recv(&mut bytes).unwrap(), 100);

        use std::{
            io::{BufRead, BufReader},
            process::{Command, Stdio},
        };
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["quotaChild", "--exact", "--ignored", "--nocapture"])
            .env(
                "unifinetQuotaPort",
                zero.local_addr().unwrap().port().to_string(),
            )
            .env(
                "unifinetQuotaAddress",
                zero.local_addr().unwrap().ip().to_string(),
            )
            .env("unifinetQuotaLease", "yes")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap());
        loop {
            let mut line = String::new();
            assert_ne!(
                output.read_line(&mut line).unwrap(),
                0,
                "Lease owner exited before readiness"
            );
            if line.contains("quotaReady") {
                break;
            }
        }
        match sender.send_to(&[4; 100], zero.local_addr().unwrap()) {
            Ok(sent) => assert_eq!(sent, 100),
            Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied),
        }
        assert!(zero.recv(&mut bytes).is_err());
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
        sender
            .send_to(&[5; 100], zero.local_addr().unwrap())
            .unwrap();
        assert_eq!(
            zero.recv(&mut bytes).unwrap(),
            100,
            "Killed lease owner must release transient rules"
        );
    }
}

#[cfg(feature = "policyStore")]
#[test]
#[ignore = "Fresh mapped-user/network namespace only; encrypted reservation and native grant"]
fn isolatedReservationCommit() {
    use std::{fs, os::unix::fs::DirBuilderExt};
    use unifinet::control::{
        ledgerStorage::openLedgerFile,
        quotaLedger::quotaLedger,
        quotaRecovery::{commitQuotaReservation, recoverQuotaLedger},
        revision::openRevisionFile,
    };
    requireNamespace();
    assert_eq!(
        std::env::var("unifinetQuotaProof").as_deref(),
        Ok("isolated")
    );
    assert!(
        std::process::Command::new("ip")
            .args(["link", "set", "lo", "up"])
            .status()
            .unwrap()
            .success()
    );
    #[allow(non_camel_case_types)]
    struct directory(std::path::PathBuf);
    impl Drop for directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        let receiver = UdpSocket::bind(bind).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let sender = UdpSocket::bind(bind).unwrap();
        let endpoint = endpointBlock {
            address: receiver.local_addr().unwrap().ip(),
            port: receiver.local_addr().unwrap().port(),
            protocol: socketProtocol::udp,
        };
        let root = directory(std::env::temp_dir().join(format!(
            "unifinetReservation{}-{}",
            std::process::id(),
            receiver.local_addr().unwrap().port()
        )));
        fs::DirBuilder::new().mode(0o700).create(&root.0).unwrap();
        for slot in ["committed", "staged", "authority"] {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(root.0.join(slot))
                .unwrap();
        }
        let mut committed = openLedgerFile(&root.0.join("committed")).unwrap();
        let mut staged = openLedgerFile(&root.0.join("staged")).unwrap();
        let epoch = [5; 16];
        let key = [6; 32];
        committed
            .replace(
                &quotaLedger::new(
                    epoch,
                    1,
                    &[endpointQuota {
                        endpoint: endpoint.clone(),
                        budgetBytes: 1024,
                    }],
                )
                .unwrap(),
                &key,
                b"committed",
            )
            .unwrap();
        let mut authority = openRevisionFile(&root.0.join("authority")).unwrap();
        authority
            .initialize(&epoch, &key, b"quota-authority")
            .unwrap();
        authority
            .advance(0, 1, &epoch, &key, b"quota-authority")
            .unwrap();
        let mut controller = unifinet::control::lease::createReservedBlocker(
            &committed.read(&key, b"committed").unwrap(),
        )
        .unwrap();
        for expected in [1, 2] {
            controller.quiesce().unwrap();
            match sender.send_to(&[1; 100], receiver.local_addr().unwrap()) {
                Ok(sent) => assert_eq!(sent, 100),
                Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied),
            }
            let mut bytes = [0; 256];
            assert!(receiver.recv(&mut bytes).is_err());
            let next = commitQuotaReservation(
                &mut committed,
                &mut staged,
                expected,
                &epoch,
                0,
                512,
                &key,
                b"committed",
                b"staged",
                |old, new| authority.advance(old, new, &epoch, &key, b"quota-authority"),
                |lease| {
                    let encrypted = fs::read(root.0.join("committed/policy"))?;
                    let saved = quotaLedger::openSealed(&encrypted, &key, b"committed")?;
                    assert_eq!(saved.revision(), expected + 1);
                    assert_eq!(saved.rows()[0].reservedBytes(), 512 * expected);
                    controller.installLease(lease)
                },
            )
            .unwrap();
            sender
                .send_to(&[2; 100], receiver.local_addr().unwrap())
                .unwrap();
            assert_eq!(receiver.recv(&mut bytes).unwrap(), 100);
            let recovered = recoverQuotaLedger(
                &committed,
                &staged,
                authority.read(&epoch, &key, b"quota-authority").unwrap(),
                &epoch,
                &key,
                b"committed",
                b"staged",
            )
            .unwrap();
            assert_eq!(recovered, next);
            let (_, replay) = quotaLedger::new(
                epoch,
                expected,
                &[endpointQuota {
                    endpoint: endpoint.clone(),
                    budgetBytes: 1024,
                }],
            )
            .unwrap()
            .reserve(0, 512)
            .unwrap();
            assert!(
                controller.installLease(&replay).is_err(),
                "Active lease cannot be replaced or replayed"
            );
            controller.quiesce().unwrap();
            assert!(
                controller.installLease(&replay).is_err(),
                "Retirement must not reset the revision barrier"
            );
        }
        let spent = recoverQuotaLedger(
            &committed,
            &staged,
            3,
            &epoch,
            &key,
            b"committed",
            b"staged",
        )
        .unwrap();
        assert_eq!(spent.rows()[0].reservedBytes(), 1024);
        assert!(
            spent.reserve(0, 1).is_err(),
            "Unused previous allowance must never be refunded"
        );
        let (_, over) = quotaLedger::new(
            epoch,
            3,
            &[endpointQuota {
                endpoint: endpoint.clone(),
                budgetBytes: 1024,
            }],
        )
        .unwrap()
        .reserve(0, 1)
        .unwrap();
        assert!(
            controller.installLease(&over).is_err(),
            "Receiver must retain its depleted allowance barrier"
        );
        drop(controller);
        drop(committed);
        drop(staged);
        drop(authority);
        let committed = openLedgerFile(&root.0.join("committed")).unwrap();
        let staged = openLedgerFile(&root.0.join("staged")).unwrap();
        let authority = openRevisionFile(&root.0.join("authority")).unwrap();
        let revision = authority.read(&epoch, &key, b"quota-authority").unwrap();
        assert_eq!(revision, 3);
        let recovered = recoverQuotaLedger(
            &committed,
            &staged,
            revision,
            &epoch,
            &key,
            b"committed",
            b"staged",
        )
        .unwrap();
        assert_eq!(recovered.rows()[0].reservedBytes(), 1024);
        assert!(recovered.reserve(0, 1).is_err());
        let restarted = unifinet::control::lease::createReservedBlocker(&recovered).unwrap();
        match sender.send_to(&[3; 100], receiver.local_addr().unwrap()) {
            Ok(sent) => assert_eq!(sent, 100),
            Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied),
        }
        assert!(
            receiver.recv(&mut [0; 256]).is_err(),
            "Restart must deny without a new committed lease"
        );
        drop(restarted);
    }
}
