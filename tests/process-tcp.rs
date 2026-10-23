#![cfg(feature = "processTcpInfo")]
#![allow(non_snake_case, non_camel_case_types)]
use std::{io, time::Duration};
use unifinet::system::{addressFamily, processes::openProcess, tcp::listProcessTcpConnections};
#[cfg(not(target_os = "linux"))]
#[test]
fn measurementsRequireANativeBackend() {
    let process = openProcess(std::process::id()).unwrap();
    assert_eq!(
        listProcessTcpConnections(&process, addressFamily::ipv4, Duration::from_secs(1), 1)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}
#[cfg(target_os = "linux")]
mod native {
    use super::*;
    use std::{
        io::{BufRead, Read, Write},
        net::{TcpListener, TcpStream},
        process::{Child, Command, Stdio},
    };
    struct childGuard(Child);
    impl Drop for childGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    #[test]
    #[ignore = "Internal child fixture, only selected by the measured process test"]
    fn childFixture() {
        assert_eq!(
            std::env::var("unifinetProcessTcpFixture").as_deref(),
            Ok("child")
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        println!("unifinetTcpReady:{}", listener.local_addr().unwrap().port());
        std::io::stdout().flush().unwrap();
        let mut byte = [0];
        let _ = std::io::stdin().read(&mut byte);
    }
    #[test]
    fn processMeasurementsRetainIdentityAndExcludeOtherProcess() {
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "native::childFixture",
                "--ignored",
                "--nocapture",
            ])
            .env("unifinetProcessTcpFixture", "child")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut child = childGuard(child);
        let (ready, wait) = std::sync::mpsc::channel();
        let output = child.0.stdout.take().unwrap();
        let reader = std::thread::spawn(move || {
            for line in std::io::BufReader::new(output).lines() {
                if let Some((_, value)) = line.unwrap().split_once("unifinetTcpReady:") {
                    ready.send(value.trim().parse::<u16>().unwrap()).unwrap();
                }
            }
        });
        let foreignPort = wait.recv_timeout(Duration::from_secs(3)).unwrap();
        let otherProcess = openProcess(child.0.id()).unwrap();
        let process = openProcess(std::process::id()).unwrap();
        let otherRows = listProcessTcpConnections(
            &otherProcess,
            addressFamily::ipv4,
            Duration::from_secs(2),
            16384,
        )
        .unwrap();
        assert!(
            otherRows
                .snapshot
                .records
                .iter()
                .any(|row| row.socket.localEndpoint.port == foreignPort)
        );
        assert_eq!(&otherRows.identity, otherProcess.identity());
        for (family, address) in [
            (addressFamily::ipv4, "127.0.0.1:0"),
            (addressFamily::ipv6, "[::1]:0"),
        ] {
            let listener = TcpListener::bind(address).unwrap();
            let mut sender = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (mut receiver, _) = listener.accept().unwrap();
            sender
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            receiver
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let endpoint = sender.local_addr().unwrap();
            let remotePort = receiver.local_addr().unwrap().port();
            let select = |snapshot: unifinet::system::tcp::processTcpConnectionSnapshot| {
                assert_eq!(&snapshot.identity, process.identity());
                assert!(!snapshot.snapshot.truncated);
                if family == addressFamily::ipv4 {
                    assert!(
                        snapshot
                            .snapshot
                            .records
                            .iter()
                            .all(|row| row.socket.localEndpoint.port != foreignPort)
                    );
                }
                snapshot
                    .snapshot
                    .records
                    .into_iter()
                    .find(|row| {
                        row.socket.localEndpoint.port == endpoint.port()
                            && row
                                .socket
                                .remoteEndpoint
                                .as_ref()
                                .is_some_and(|peer| peer.port == remotePort)
                    })
                    .unwrap()
            };
            let before = select(
                listProcessTcpConnections(&process, family, Duration::from_secs(2), 16384).unwrap(),
            );
            sender.write_all(&[7; 4096]).unwrap();
            let mut bytes = [0; 4096];
            receiver.read_exact(&mut bytes).unwrap();
            let after = select(
                listProcessTcpConnections(&process, family, Duration::from_secs(2), 16384).unwrap(),
            );
            assert_eq!(before.socket.nativeCookie, after.socket.nativeCookie);
            assert!(
                after.info.unwrap().sentBytes.unwrap().value
                    >= before.info.unwrap().sentBytes.unwrap().value + 4096
            );
            let association = after.socket.processAssociations.unwrap();
            assert_eq!(association[0].processId, process.identity().processId);
            assert_eq!(
                association[0].basis,
                unifinet::system::sockets::associationBasis::nativeDescriptorInodeMatch
            );
            let bounded =
                listProcessTcpConnections(&process, family, Duration::from_secs(2), 1).unwrap();
            assert_eq!(bounded.snapshot.records.len(), 1);
            assert!(bounded.snapshot.truncated);
        }
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        reader.join().unwrap();
        assert_eq!(
            listProcessTcpConnections(
                &otherProcess,
                addressFamily::ipv4,
                Duration::from_secs(1),
                1
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::NotFound
        );
    }
}
