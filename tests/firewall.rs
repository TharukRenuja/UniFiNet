#![cfg(feature = "firewall")]
#![allow(non_snake_case)]
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
#[test]
fn unsupportedBackendIsExplicit() {
    assert_eq!(
        unifinet::control::firewall::createTransientInboundBlocker()
            .err()
            .unwrap()
            .kind(),
        std::io::ErrorKind::Unsupported
    );
    assert_eq!(
        unifinet::control::firewall::createTransientBlocker()
            .err()
            .unwrap()
            .kind(),
        std::io::ErrorKind::Unsupported
    );
}
#[cfg(target_os = "linux")]
mod native {
    use std::{
        fs,
        io::{self, BufRead, Write},
        net::{TcpListener, TcpStream, UdpSocket},
        process::{Child, Command, Stdio},
        time::{Duration, Instant},
    };
    use unifinet::{
        control::firewall::{createTransientBlocker, endpointBlock},
        system::socketProtocol,
    };
    fn requireIsolated() {
        assert_eq!(
            std::env::var("unifinetFirewallProof").as_deref(),
            Ok("isolated"),
            "Run only through the disposable namespace proof guide"
        );
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let map = fs::read_to_string("/proc/self/uid_map").unwrap();
        let values = map
            .split_whitespace()
            .map(|value| value.parse::<u64>().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(values.len(), 3);
        assert_eq!(values[0], 0);
        assert!(values[1] > 0);
        assert_eq!(
            values[2], 1,
            "Require a root mapping of one non-root host UID; never run on the host as root"
        );
    }
    fn nft(arguments: &[&str]) -> std::process::Output {
        Command::new("nft").args(arguments).output().unwrap()
    }
    fn tables() -> Vec<String> {
        let output = nft(&["--json", "list", "tables"]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let data: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        data["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|value| value.get("table"))
            .filter(|value| value["family"] == "inet")
            .filter_map(|value| value["name"].as_str().map(str::to_owned))
            .collect()
    }
    fn ownedTables() -> Vec<String> {
        tables()
            .into_iter()
            .filter(|name| {
                name.len() == 40
                    && name.starts_with("unifinet")
                    && name[8..].bytes().all(|value| value.is_ascii_hexdigit())
            })
            .collect()
    }
    fn awaitCleanup() {
        let started = Instant::now();
        while !ownedTables().is_empty() {
            assert!(
                started.elapsed() < Duration::from_secs(3),
                "Owned table was not cleaned"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    fn probe(sender: &UdpSocket, receiver: &UdpSocket, blocked: bool) {
        let sent = sender.send_to(b"proof", receiver.local_addr().unwrap());
        let mut bytes = [0; 64];
        let read = receiver.recv_from(&mut bytes);
        if blocked {
            if let Err(error) = sent {
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            }
            let error = read.unwrap_err();
            assert!([io::ErrorKind::WouldBlock, io::ErrorKind::TimedOut].contains(&error.kind()));
        } else {
            assert_eq!(sent.unwrap(), 5);
            assert_eq!(read.unwrap().0, 5);
        }
    }
    #[allow(non_camel_case_types)]
    struct childGuard(Child);
    impl Drop for childGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    #[test]
    #[ignore = "Explicit fresh mapped-user/network namespace only"]
    fn isolatedInboundSourcePolicy() {
        use unifinet::control::firewall::{createTransientInboundBlocker, subnetBlock};
        requireIsolated();
        assert_ne!(
            fs::read_link("/proc/self/ns/net").unwrap(),
            std::path::PathBuf::from(std::env::var("unifinetInboundOriginalNet").unwrap())
        );
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(30));
            std::process::exit(124);
        });
        assert!(
            Command::new("ip")
                .args(["link", "set", "lo", "up"])
                .status()
                .unwrap()
                .success()
        );
        for address in ["2001:db8:1::1/64", "2001:db8:2::1/64", "2001:db8:3::1/64"] {
            assert!(
                Command::new("ip")
                    .args(["-6", "addr", "add", address, "dev", "lo", "nodad"])
                    .status()
                    .unwrap()
                    .success()
            );
        }
        assert!(ownedTables().is_empty());
        for (source, outside, local, network, prefix) in [
            ("127.0.0.2", "127.0.1.1", "127.1.0.1", "127.0.0.0", 24),
            (
                "2001:db8:1::1",
                "2001:db8:2::1",
                "2001:db8:3::1",
                "2001:db8:1::",
                64,
            ),
        ] {
            let source: std::net::IpAddr = source.parse().unwrap();
            let outside: std::net::IpAddr = outside.parse().unwrap();
            let local: std::net::IpAddr = local.parse().unwrap();
            let receiver = UdpSocket::bind((local, 0)).unwrap();
            let other = UdpSocket::bind((local, 0)).unwrap();
            for socket in [&receiver, &other] {
                socket
                    .set_read_timeout(Some(Duration::from_millis(100)))
                    .unwrap();
            }
            let sender = UdpSocket::bind((source, 0)).unwrap();
            let unselected = UdpSocket::bind((outside, 0)).unwrap();
            probe(&sender, &receiver, false);
            let rule = subnetBlock {
                network: network.parse().unwrap(),
                prefixLength: prefix,
                port: receiver.local_addr().unwrap().port(),
                protocol: socketProtocol::udp,
            };
            let mut controller = createTransientInboundBlocker().unwrap();
            controller
                .replaceSourceSubnets(std::slice::from_ref(&rule))
                .unwrap();
            probe(&sender, &receiver, true);
            probe(&unselected, &receiver, false);
            probe(&sender, &other, false);
            let mut invalid = rule.clone();
            invalid.port = 0;
            assert_eq!(
                controller
                    .replaceSourceSubnets(&[rule.clone(), invalid])
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
            probe(&sender, &receiver, true);
            controller.replaceSourceSubnets(&[]).unwrap();
            probe(&sender, &receiver, false);
            controller.replaceSourceSubnets(&[rule]).unwrap();
            probe(&sender, &receiver, true);
            drop(controller);
            awaitCleanup();
            probe(&sender, &receiver, false);
        }
        use std::io::Read;
        for local in ["127.1.0.1", "2001:db8:3::1"] {
            let local: std::net::IpAddr = local.parse().unwrap();
            let listener = TcpListener::bind((local, 0)).unwrap();
            let target = listener.local_addr().unwrap();
            let mut client = TcpStream::connect_timeout(&target, Duration::from_secs(1)).unwrap();
            let (mut server, source) = listener.accept().unwrap();
            client
                .set_write_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            server
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            client.write_all(&[1]).unwrap();
            let mut byte = [0];
            server.read_exact(&mut byte).unwrap();
            assert_eq!(byte, [1]);
            let rule = subnetBlock {
                network: source.ip(),
                prefixLength: if source.is_ipv4() { 32 } else { 128 },
                port: target.port(),
                protocol: socketProtocol::tcp,
            };
            let mut controller = createTransientInboundBlocker().unwrap();
            controller
                .replaceSourceSubnets(std::slice::from_ref(&rule))
                .unwrap();
            client.write_all(&[2]).unwrap();
            server
                .set_read_timeout(Some(Duration::from_millis(150)))
                .unwrap();
            let error = server.read_exact(&mut byte).unwrap_err();
            assert!([io::ErrorKind::WouldBlock, io::ErrorKind::TimedOut].contains(&error.kind()));
            assert!(TcpStream::connect_timeout(&target, Duration::from_millis(150)).is_err());
            controller.replaceSourceSubnets(&[]).unwrap();
            server
                .set_read_timeout(Some(Duration::from_secs(4)))
                .unwrap();
            server.read_exact(&mut byte).unwrap();
            assert_eq!(byte, [2]);
            controller.replaceSourceSubnets(&[rule]).unwrap();
            client.write_all(&[3]).unwrap();
            server
                .set_read_timeout(Some(Duration::from_millis(150)))
                .unwrap();
            let error = server.read_exact(&mut byte).unwrap_err();
            assert!([io::ErrorKind::WouldBlock, io::ErrorKind::TimedOut].contains(&error.kind()));
            drop(controller);
            awaitCleanup();
            server
                .set_read_timeout(Some(Duration::from_secs(4)))
                .unwrap();
            server.read_exact(&mut byte).unwrap();
            assert_eq!(byte, [3]);
        }
    }
    #[cfg(feature = "policyStore")]
    #[test]
    #[ignore = "Explicit isolated user/network namespace only; never a host firewall test"]
    fn isolatedPolicyRecovery() {
        use std::{cell::Cell, os::unix::fs::DirBuilderExt, path::PathBuf};
        use unifinet::control::{
            firewall::{endpointBlocker, subnetBlock},
            flows::{flowPolicy, flowPolicyUpdate},
            recovery::{commitPolicy, policyRecoveryPhase, restorePolicy},
            storage::openPolicyFile,
        };
        requireIsolated();
        assert!(ownedTables().is_empty());
        #[allow(non_camel_case_types)]
        struct privateDirectory(PathBuf);
        impl Drop for privateDirectory {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let root = std::env::temp_dir().join(format!(
            "unifinetRecovery{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let directory = privateDirectory(root);
        for name in ["committed", "staged"] {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(directory.0.join(name))
                .unwrap();
        }
        let mut committed = openPolicyFile(&directory.0.join("committed")).unwrap();
        let mut staged = openPolicyFile(&directory.0.join("staged")).unwrap();
        let key = [73; 32];
        // This fixture models an anchor; it does not qualify durable native revision custody.
        let anchor = Cell::new(0);
        let advance = |expected, next| {
            if anchor.get() != expected {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Anchor mismatch",
                ));
            }
            anchor.set(next);
            Ok(())
        };
        let apply = |controller: &mut endpointBlocker, update: &flowPolicyUpdate| match update {
            flowPolicyUpdate::publish { policy } => controller.replaceSubnets(policy.rules()),
            flowPolicyUpdate::revoke { .. } => controller.replaceSubnets(&[]),
        };
        let receivers = [
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            UdpSocket::bind("[::1]:0").unwrap(),
        ];
        let senders = [
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            UdpSocket::bind("[::1]:0").unwrap(),
        ];
        let controlReceiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let controlSender = UdpSocket::bind("127.0.0.1:0").unwrap();
        controlReceiver
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let rules = receivers
            .iter()
            .map(|receiver| {
                receiver
                    .set_read_timeout(Some(Duration::from_millis(100)))
                    .unwrap();
                let address = receiver.local_addr().unwrap();
                subnetBlock::from(&endpointBlock {
                    address: address.ip(),
                    port: address.port(),
                    protocol: socketProtocol::udp,
                })
            })
            .collect::<Vec<_>>();
        for (sender, receiver) in senders.iter().zip(&receivers) {
            probe(sender, receiver, false);
        }
        let mut controller = createTransientBlocker().unwrap();
        commitPolicy(
            &mut committed,
            &mut staged,
            flowPolicyUpdate::publish {
                policy: flowPolicy::new(1, &rules).unwrap(),
            },
            anchor.get(),
            &key,
            b"committed",
            b"staged",
            advance,
            |update| apply(&mut controller, update),
        )
        .unwrap();
        assert_eq!(anchor.get(), 1);
        for (sender, receiver) in senders.iter().zip(&receivers) {
            probe(sender, receiver, true);
        }
        probe(&controlSender, &controlReceiver, false);
        // Dropping an owned scope is transient enforcement loss, not a process-crash test.
        drop(controller);
        awaitCleanup();
        for (sender, receiver) in senders.iter().zip(&receivers) {
            probe(sender, receiver, false);
        }
        let mut controller = createTransientBlocker().unwrap();
        restorePolicy(
            &mut committed,
            &mut staged,
            anchor.get(),
            &key,
            b"committed",
            b"staged",
            |update| apply(&mut controller, update),
        )
        .unwrap();
        for (sender, receiver) in senders.iter().zip(&receivers) {
            probe(sender, receiver, true);
        }
        probe(&controlSender, &controlReceiver, false);
        commitPolicy(
            &mut committed,
            &mut staged,
            flowPolicyUpdate::revoke { revision: 2 },
            anchor.get(),
            &key,
            b"committed",
            b"staged",
            advance,
            |update| apply(&mut controller, update),
        )
        .unwrap();
        for (sender, receiver) in senders.iter().zip(&receivers) {
            probe(sender, receiver, false);
        }
        let installCalled = Cell::new(false);
        let failure = commitPolicy(
            &mut committed,
            &mut staged,
            flowPolicyUpdate::publish {
                policy: flowPolicy::new(3, &rules).unwrap(),
            },
            anchor.get(),
            &key,
            b"committed",
            b"staged",
            |expected, next| {
                advance(expected, next)?;
                Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "After anchor advancement",
                ))
            },
            |update| {
                installCalled.set(true);
                apply(&mut controller, update)
            },
        )
        .err()
        .unwrap();
        assert_eq!(failure.phase, policyRecoveryPhase::anchor);
        assert_eq!(anchor.get(), 3);
        assert!(!installCalled.get());
        assert_eq!(committed.read(&key, b"committed").unwrap().revision(), 2);
        assert_eq!(staged.read(&key, b"staged").unwrap().revision(), 3);
        for (sender, receiver) in senders.iter().zip(&receivers) {
            probe(sender, receiver, false);
        }
        restorePolicy(
            &mut committed,
            &mut staged,
            anchor.get(),
            &key,
            b"committed",
            b"staged",
            |update| apply(&mut controller, update),
        )
        .unwrap();
        assert_eq!(committed.read(&key, b"committed").unwrap().revision(), 3);
        for (sender, receiver) in senders.iter().zip(&receivers) {
            probe(sender, receiver, true);
        }
        probe(&controlSender, &controlReceiver, false);
        commitPolicy(
            &mut committed,
            &mut staged,
            flowPolicyUpdate::revoke { revision: 4 },
            anchor.get(),
            &key,
            b"committed",
            b"staged",
            advance,
            |update| apply(&mut controller, update),
        )
        .unwrap();
        for (sender, receiver) in senders.iter().zip(&receivers) {
            probe(sender, receiver, false);
        }
        drop(controller);
        awaitCleanup();
    }
    #[test]
    #[ignore = "Explicit isolated user/network namespace only; read-only existing cgroups"]
    fn isolatedSocketCgroupPolicy() {
        use unifinet::control::firewall::subnetBlock;
        requireIsolated();
        assert!(ownedTables().is_empty());
        let membership = fs::read_to_string("/proc/self/cgroup").unwrap();
        let path = membership
            .lines()
            .find_map(|line| line.strip_prefix("0::/"))
            .unwrap();
        assert!(!path.is_empty(), "A non-root existing cgroup is required");
        assert!(std::path::Path::new("/sys/fs/cgroup").join(path).is_dir());
        assert!(
            std::path::Path::new("/sys/fs/cgroup/init.scope").is_dir(),
            "An unrelated init.scope is required"
        );
        assert!(!path.starts_with("init.scope"));
        let receivers = [
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            UdpSocket::bind("[::1]:0").unwrap(),
        ];
        let senders = [
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            UdpSocket::bind("[::1]:0").unwrap(),
        ];
        let mut rules = Vec::new();
        for (sender, receiver) in senders.iter().zip(&receivers) {
            receiver
                .set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            probe(sender, receiver, false);
            rules.push(subnetBlock::from(&endpointBlock {
                address: receiver.local_addr().unwrap().ip(),
                port: receiver.local_addr().unwrap().port(),
                protocol: socketProtocol::udp,
            }));
        }
        let listeners = [
            TcpListener::bind("127.0.0.1:0").unwrap(),
            TcpListener::bind("[::1]:0").unwrap(),
        ];
        for listener in &listeners {
            let address = listener.local_addr().unwrap();
            rules.push(subnetBlock::from(&endpointBlock {
                address: address.ip(),
                port: address.port(),
                protocol: socketProtocol::tcp,
            }));
        }
        let mut controller = createTransientBlocker().unwrap();
        controller
            .replaceForLinuxSocketCgroup(path, &rules)
            .unwrap();
        for (sender, receiver) in senders.iter().zip(&receivers) {
            probe(sender, receiver, true);
        }
        for listener in &listeners {
            assert!(
                TcpStream::connect_timeout(
                    &listener.local_addr().unwrap(),
                    Duration::from_millis(150)
                )
                .is_err()
            );
        }
        for invalid in ["", "/", "../init.scope", "a;flush ruleset", "a\""] {
            assert_eq!(
                controller
                    .replaceForLinuxSocketCgroup(invalid, &rules)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        let mut invalid = rules[0].clone();
        invalid.port = 0;
        assert!(
            controller
                .replaceForLinuxSocketCgroup(path, &[invalid])
                .is_err()
        );
        probe(&senders[0], &receivers[0], true);
        controller
            .replaceForLinuxSocketCgroup("init.scope", &rules)
            .unwrap();
        for (sender, receiver) in senders.iter().zip(&receivers) {
            probe(sender, receiver, false);
        }
        for listener in &listeners {
            let client =
                TcpStream::connect_timeout(&listener.local_addr().unwrap(), Duration::from_secs(1))
                    .unwrap();
            drop(listener.accept().unwrap());
            drop(client);
        }
        controller
            .replaceForLinuxSocketCgroup(path, &rules)
            .unwrap();
        controller.replaceForLinuxSocketCgroup(path, &[]).unwrap();
        probe(&senders[0], &receivers[0], false);
        controller
            .replaceForLinuxSocketCgroup(path, &rules)
            .unwrap();
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWCGROUP) }, 0);
        assert_eq!(
            controller
                .replaceForLinuxSocketCgroup(path, &[])
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        probe(&senders[0], &receivers[0], true);
        drop(controller);
        awaitCleanup();
        for (sender, receiver) in senders.iter().zip(&receivers) {
            probe(sender, receiver, false);
        }
    }
    #[test]
    #[ignore = "Explicit isolated user/network namespace only; never a host firewall test"]
    fn isolatedEndpointLifecycle() {
        requireIsolated();
        assert!(ownedTables().is_empty());
        assert!(
            nft(&["create", "table", "inet", "unifinetSentinel"])
                .status
                .success()
        );
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = receiver.local_addr().unwrap();
        let receiver6 = UdpSocket::bind("[::1]:0").unwrap();
        receiver6
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let sender6 = UdpSocket::bind("[::1]:0").unwrap();
        let address6 = receiver6.local_addr().unwrap();
        let other = UdpSocket::bind("127.0.0.1:0").unwrap();
        other
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        probe(&sender, &receiver, false);
        probe(&sender6, &receiver6, false);
        let mut controller = createTransientBlocker().unwrap();
        assert_eq!(ownedTables().len(), 1);
        let rule = endpointBlock {
            address: address.ip(),
            port: address.port(),
            protocol: socketProtocol::udp,
        };
        let rule6 = endpointBlock {
            address: address6.ip(),
            port: address6.port(),
            protocol: socketProtocol::udp,
        };
        controller.replace(&[rule.clone(), rule6.clone()]).unwrap();
        probe(&sender, &receiver, true);
        probe(&sender6, &receiver6, true);
        probe(&sender, &other, false);
        let otherAddress = UdpSocket::bind(("127.0.0.2", address.port())).unwrap();
        otherAddress
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        probe(&sender, &otherAddress, false);

        let listener = TcpListener::bind(address).unwrap();
        let stream = TcpStream::connect_timeout(&address, Duration::from_secs(1)).unwrap();
        let accepted = listener.accept().unwrap();
        drop((stream, accepted));
        let mut invalid = rule.clone();
        invalid.port = 0;
        assert!(controller.replace(&[rule.clone(), invalid]).is_err());
        probe(&sender, &receiver, true);
        use std::os::fd::AsRawFd;
        let originalNamespace = fs::File::open("/proc/thread-self/ns/net").unwrap();
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        let scopeError = controller.replace(&[]).unwrap_err();
        assert_eq!(scopeError.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            unsafe { libc::setns(originalNamespace.as_raw_fd(), libc::CLONE_NEWNET) },
            0
        );
        probe(&sender, &receiver, true);
        let name = ownedTables().pop().unwrap();
        assert!(
            !nft(&["delete", "table", "inet", &name]).status.success(),
            "A separate socket must not manipulate an owned table"
        );
        controller.replace(&[rule6]).unwrap();
        probe(&sender, &receiver, false);
        probe(&sender6, &receiver6, true);
        let listener6 = TcpListener::bind(address6).unwrap();
        let stream6 = TcpStream::connect_timeout(&address6, Duration::from_secs(1)).unwrap();
        drop((stream6, listener6.accept().unwrap()));
        let tcp4 = endpointBlock {
            address: address.ip(),
            port: address.port(),
            protocol: socketProtocol::tcp,
        };
        let tcp6 = endpointBlock {
            address: address6.ip(),
            port: address6.port(),
            protocol: socketProtocol::tcp,
        };
        controller.replace(&[tcp4, tcp6]).unwrap();
        for target in [address, address6] {
            let error =
                TcpStream::connect_timeout(&target, Duration::from_millis(150)).unwrap_err();
            assert!(
                [io::ErrorKind::PermissionDenied, io::ErrorKind::TimedOut].contains(&error.kind()),
                "{error}"
            );
        }
        probe(&sender, &receiver, false);
        probe(&sender6, &receiver6, false);
        controller.replace(&[]).unwrap();
        for (target, listener) in [(address, &listener), (address6, &listener6)] {
            let stream = TcpStream::connect_timeout(&target, Duration::from_secs(1)).unwrap();
            drop((stream, listener.accept().unwrap()));
        }
        probe(&sender6, &receiver6, false);
        controller.replace(&[rule]).unwrap();
        drop(controller);
        awaitCleanup();
        probe(&sender, &receiver, false);
        assert!(tables().contains(&"unifinetSentinel".to_owned()));
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "native::crashFixture",
                "--ignored",
                "--nocapture",
                "--quiet",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut child = childGuard(child);
        let stdout = child.0.stdout.take().unwrap();
        let (sender, ready) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            for line in io::BufReader::new(stdout).lines() {
                if line.unwrap().contains("unifinetReady") {
                    sender.send(()).unwrap();
                    break;
                }
            }
        });
        ready.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(ownedTables().len(), 1);
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        reader.join().unwrap();
        awaitCleanup();
        assert!(tables().contains(&"unifinetSentinel".to_owned()));
        assert!(
            nft(&["delete", "table", "inet", "unifinetSentinel"])
                .status
                .success()
        );
    }
    #[test]
    #[ignore = "Explicit isolated user/network namespace only; never a host firewall test"]
    fn isolatedSubnetTargetsRetainFamilyScopeAndLegacyHosts() {
        use unifinet::control::firewall::subnetBlock;
        requireIsolated();
        assert!(ownedTables().is_empty());
        for address in ["2001:db8:1::1/64", "2001:db8:1::2/64", "2001:db8:2::1/64"] {
            assert!(
                Command::new("ip")
                    .args(["-6", "addr", "add", address, "dev", "lo", "nodad"])
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let first = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = first.local_addr().unwrap().port();
        let second = UdpSocket::bind(("127.0.0.2", port)).unwrap();
        let outside = UdpSocket::bind(("127.0.1.1", port)).unwrap();
        let first6 = UdpSocket::bind(("2001:db8:1::1", port)).unwrap();
        let second6 = UdpSocket::bind(("2001:db8:1::2", port)).unwrap();
        let outside6 = UdpSocket::bind(("2001:db8:2::1", port)).unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sender6 = UdpSocket::bind("[2001:db8:1::1]:0").unwrap();
        for receiver in [&first, &second, &outside, &first6, &second6, &outside6] {
            receiver
                .set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
        }
        for receiver in [&first, &second, &outside] {
            probe(&sender, receiver, false);
        }
        for receiver in [&first6, &second6, &outside6] {
            probe(&sender6, receiver, false);
        }
        let mut controller = createTransientBlocker().unwrap();
        let rule = subnetBlock {
            network: "127.0.0.0".parse().unwrap(),
            prefixLength: 24,
            port,
            protocol: socketProtocol::udp,
        };
        let rule6 = subnetBlock {
            network: "2001:db8:1::".parse().unwrap(),
            prefixLength: 64,
            port,
            protocol: socketProtocol::udp,
        };
        controller
            .replaceSubnets(&[rule.clone(), rule6.clone()])
            .unwrap();
        for receiver in [&first, &second] {
            probe(&sender, receiver, true);
        }
        for receiver in [&first6, &second6] {
            probe(&sender6, receiver, true);
        }
        probe(&sender, &outside, false);
        probe(&sender6, &outside6, false);
        let tcp = TcpListener::bind(("127.0.0.1", port)).unwrap();
        assert!(
            TcpStream::connect_timeout(&tcp.local_addr().unwrap(), Duration::from_secs(1)).is_ok()
        );
        let mut invalid = rule.clone();
        invalid.network = "127.0.0.1".parse().unwrap();
        assert!(controller.replaceSubnets(&[rule.clone(), invalid]).is_err());
        probe(&sender, &first, true);
        probe(&sender6, &first6, true);
        let all4 = subnetBlock {
            network: "0.0.0.0".parse().unwrap(),
            prefixLength: 0,
            ..rule
        };
        controller.replaceSubnets(&[all4]).unwrap();
        for receiver in [&first, &second, &outside] {
            probe(&sender, receiver, true);
        }
        for receiver in [&first6, &second6, &outside6] {
            probe(&sender6, receiver, false);
        }
        let all6 = subnetBlock {
            network: "::".parse().unwrap(),
            prefixLength: 0,
            ..rule6
        };
        controller.replaceSubnets(&[all6]).unwrap();
        for receiver in [&first6, &second6, &outside6] {
            probe(&sender6, receiver, true);
        }
        for receiver in [&first, &second, &outside] {
            probe(&sender, receiver, false);
        }
        controller
            .replace(&[endpointBlock {
                address: "127.0.0.1".parse().unwrap(),
                port,
                protocol: socketProtocol::udp,
            }])
            .unwrap();
        probe(&sender, &first, true);
        probe(&sender, &second, false);
        probe(&sender6, &first6, false);
        drop(controller);
        awaitCleanup();
        probe(&sender, &first, false);
    }
    #[test]
    #[ignore = "Explicit isolated user/network namespace only; never a host firewall test"]
    fn isolatedControllersRemainIndependent() {
        requireIsolated();
        assert!(ownedTables().is_empty());
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let first = UdpSocket::bind("127.0.0.1:0").unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").unwrap();
        for receiver in [&first, &second] {
            receiver
                .set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            probe(&sender, receiver, false);
        }
        let rule = |receiver: &UdpSocket| endpointBlock {
            address: receiver.local_addr().unwrap().ip(),
            port: receiver.local_addr().unwrap().port(),
            protocol: socketProtocol::udp,
        };
        let mut firstController = createTransientBlocker().unwrap();
        let mut secondController = createTransientBlocker().unwrap();
        assert_eq!(ownedTables().len(), 2);
        firstController.replace(&[rule(&first)]).unwrap();
        secondController.replace(&[rule(&second)]).unwrap();
        probe(&sender, &first, true);
        probe(&sender, &second, true);
        firstController.replace(&[]).unwrap();
        probe(&sender, &first, false);
        probe(&sender, &second, true);
        firstController.replace(&[rule(&second)]).unwrap();
        secondController.replace(&[]).unwrap();
        probe(&sender, &second, true);
        secondController.replace(&[rule(&second)]).unwrap();
        drop(firstController);
        assert_eq!(ownedTables().len(), 1);
        probe(&sender, &first, false);
        probe(&sender, &second, true);
        drop(secondController);
        awaitCleanup();
        probe(&sender, &second, false);
    }
    #[test]
    #[ignore = "Internal isolated crash fixture; parent kills the process"]
    fn crashFixture() {
        requireIsolated();
        let mut controller = createTransientBlocker().unwrap();
        controller
            .replace(&[endpointBlock {
                address: "127.0.0.1".parse().unwrap(),
                port: 9,
                protocol: socketProtocol::udp,
            }])
            .unwrap();
        println!("unifinetReady");
        io::stdout().flush().unwrap();
        std::thread::sleep(Duration::from_secs(20));
        drop(controller);
    }
}

#[cfg(target_os = "windows")]
mod windowsNative {
    #[test]
    #[ignore = "Explicit administrator/disposable Windows VM inbound filter qualification"]
    fn temporaryInboundSourcePolicy() {
        use unifinet::control::firewall::{createTransientInboundBlocker, subnetBlock};
        assert_eq!(
            std::env::var("unifinetFirewallProof").as_deref(),
            Ok("disposableWindows")
        );
        for host in ["127.0.0.1", "::1"] {
            let ip: std::net::IpAddr = host.parse().unwrap();
            let receiver = UdpSocket::bind((ip, 0)).unwrap();
            let other = UdpSocket::bind((ip, 0)).unwrap();
            for socket in [&receiver, &other] {
                socket
                    .set_read_timeout(Some(Duration::from_millis(150)))
                    .unwrap();
            }
            let check = |socket: &UdpSocket, blocked| {
                let sender = UdpSocket::bind((ip, 0)).unwrap();
                probe(&sender, socket, blocked);
            };
            check(&receiver, false);
            let rule = subnetBlock {
                network: ip,
                prefixLength: if ip.is_ipv4() { 32 } else { 128 },
                port: receiver.local_addr().unwrap().port(),
                protocol: socketProtocol::udp,
            };
            let mut controller = createTransientInboundBlocker().unwrap();
            controller.replaceSourceSubnets(&[rule.clone()]).unwrap();
            check(&receiver, true);
            check(&other, false);
            let mut invalid = rule.clone();
            invalid.port = 0;
            assert!(controller.replaceSourceSubnets(&[invalid]).is_err());
            check(&receiver, true);
            controller.replaceSourceSubnets(&[]).unwrap();
            check(&receiver, false);
            controller.replaceSourceSubnets(&[rule]).unwrap();
            drop(controller);
            check(&receiver, false);
        }
    }

    use std::{
        io,
        net::{TcpListener, TcpStream, UdpSocket},
        time::Duration,
    };
    use unifinet::{
        control::firewall::{createTransientBlocker, endpointBlock},
        system::socketProtocol,
    };
    fn probe(sender: &UdpSocket, receiver: &UdpSocket, blocked: bool) {
        let sent = sender.send_to(b"proof", receiver.local_addr().unwrap());
        let mut bytes = [0; 16];
        let read = receiver.recv_from(&mut bytes);
        if blocked {
            if let Err(error) = sent {
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            }
            let error = read.unwrap_err();
            assert!(
                [
                    io::ErrorKind::WouldBlock,
                    io::ErrorKind::TimedOut,
                    io::ErrorKind::PermissionDenied
                ]
                .contains(&error.kind()),
                "{error}"
            );
        } else {
            assert_eq!(sent.unwrap(), 5);
            assert_eq!(read.unwrap().0, 5);
        }
    }
    #[test]
    #[ignore = "Requires administrator in a disposable Windows VM; explicitly changes temporary loopback subnet filters"]
    fn temporarySubnetLifecycle() {
        use unifinet::control::firewall::subnetBlock;
        assert_eq!(
            std::env::var("unifinetFirewallProof").as_deref(),
            Ok("disposableWindows")
        );
        let first = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = first.local_addr().unwrap().port();
        let second = UdpSocket::bind(("127.0.0.2", port)).unwrap();
        let outside = UdpSocket::bind(("127.0.1.1", port)).unwrap();
        let receiver6 = UdpSocket::bind(("::1", port)).unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sender6 = UdpSocket::bind("[::1]:0").unwrap();
        for receiver in [&first, &second, &outside, &receiver6] {
            receiver
                .set_read_timeout(Some(Duration::from_millis(150)))
                .unwrap();
        }
        for receiver in [&first, &second, &outside] {
            probe(&sender, receiver, false);
        }
        probe(&sender6, &receiver6, false);
        let mut controller = createTransientBlocker().unwrap();
        let rule = subnetBlock {
            network: "127.0.0.0".parse().unwrap(),
            prefixLength: 24,
            port,
            protocol: socketProtocol::udp,
        };
        controller.replaceSubnets(&[rule.clone()]).unwrap();
        probe(&sender, &first, true);
        probe(&sender, &second, true);
        probe(&sender, &outside, false);
        probe(&sender6, &receiver6, false);
        let mut invalid = rule.clone();
        invalid.network = "127.0.0.1".parse().unwrap();
        assert!(controller.replaceSubnets(&[invalid]).is_err());
        probe(&sender, &first, true);
        controller
            .replaceSubnets(&[subnetBlock {
                network: "0.0.0.0".parse().unwrap(),
                prefixLength: 0,
                ..rule
            }])
            .unwrap();
        for receiver in [&first, &second, &outside] {
            probe(&sender, receiver, true);
        }
        probe(&sender6, &receiver6, false);
        controller
            .replaceSubnets(&[subnetBlock {
                network: "::".parse().unwrap(),
                prefixLength: 127,
                port,
                protocol: socketProtocol::udp,
            }])
            .unwrap();
        probe(&sender6, &receiver6, true);
        probe(&sender, &first, false);
        controller
            .replaceSubnets(&[subnetBlock {
                network: "::".parse().unwrap(),
                prefixLength: 0,
                port,
                protocol: socketProtocol::udp,
            }])
            .unwrap();
        probe(&sender6, &receiver6, true);
        probe(&sender, &first, false);
        drop(controller);
        probe(&sender6, &receiver6, false);
        probe(&sender, &first, false);
    }
    #[test]
    #[ignore = "Requires administrator in a disposable Windows VM; explicitly changes temporary loopback filters"]
    fn temporaryEndpointLifecycle() {
        assert_eq!(
            std::env::var("unifinetFirewallProof").as_deref(),
            Ok("disposableWindows")
        );
        for host in ["127.0.0.1", "::1"] {
            let ip: std::net::IpAddr = host.parse().unwrap();
            let receiver = UdpSocket::bind((ip, 0)).unwrap();
            receiver
                .set_read_timeout(Some(Duration::from_millis(150)))
                .unwrap();
            let sender = UdpSocket::bind((ip, 0)).unwrap();
            let other = UdpSocket::bind((ip, 0)).unwrap();
            other
                .set_read_timeout(Some(Duration::from_millis(150)))
                .unwrap();
            let address = receiver.local_addr().unwrap();
            let listener = TcpListener::bind(address).unwrap();
            probe(&sender, &receiver, false);
            let rule = endpointBlock {
                address: ip,
                port: address.port(),
                protocol: socketProtocol::udp,
            };
            let mut controller = createTransientBlocker().unwrap();
            let mut second = createTransientBlocker().unwrap();
            controller.replace(&[rule.clone()]).unwrap();
            probe(&sender, &receiver, true);
            probe(&sender, &other, false);
            let connection = TcpStream::connect_timeout(&address, Duration::from_secs(1)).unwrap();
            drop((connection, listener.accept().unwrap()));
            let mut invalid = rule.clone();
            invalid.port = 0;
            assert_eq!(
                controller.replace(&[invalid]).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            probe(&sender, &receiver, true);
            second.replace(&[rule.clone()]).unwrap();
            controller.replace(&[]).unwrap();
            probe(&sender, &receiver, true);
            drop(second);
            probe(&sender, &receiver, false);
            controller
                .replace(&[endpointBlock {
                    protocol: socketProtocol::tcp,
                    ..rule.clone()
                }])
                .unwrap();
            let error =
                TcpStream::connect_timeout(&address, Duration::from_millis(250)).unwrap_err();
            assert!(
                [io::ErrorKind::PermissionDenied, io::ErrorKind::TimedOut].contains(&error.kind()),
                "{error}"
            );
            probe(&sender, &receiver, false);
            drop(controller);
            let connection = TcpStream::connect_timeout(&address, Duration::from_secs(1)).unwrap();
            drop((connection, listener.accept().unwrap()));
        }
    }
}
