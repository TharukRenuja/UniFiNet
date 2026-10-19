#![cfg(feature = "firewall")]
#![allow(non_snake_case)]
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
#[test]
fn unsupportedBackendIsExplicit() {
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
