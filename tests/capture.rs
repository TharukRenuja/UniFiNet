#![cfg(feature = "capture")]
#![allow(non_snake_case)]
use unifinet::observe::capture::listCaptureDevices;
#[cfg(target_os = "linux")]
use unifinet::observe::capture::{captureOptions, openCapture};
#[test]
fn invalidLimitsNeverEnumerateOrActivate() {
    assert!(listCaptureDevices(0).is_err());
    assert!(listCaptureDevices(4097).is_err());
}
#[cfg(target_os = "linux")]
#[test]
#[ignore = "Explicit disposable user/network namespace only; never host capture"]
fn isolatedLoopbackCapture() {
    use std::{
        io,
        net::UdpSocket,
        time::{Duration, Instant},
    };
    assert_eq!(
        std::env::var("unifinetCaptureProof").as_deref(),
        Ok("isolated")
    );
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let map = std::fs::read_to_string("/proc/self/uid_map").unwrap();
    let values = map
        .split_whitespace()
        .map(|value| value.parse::<u64>().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(values.len(), 3);
    assert_eq!(values[0], 0);
    assert!(values[1] > 0);
    assert_eq!(values[2], 1);
    let devices = listCaptureDevices(4096).unwrap();
    assert!(!devices.truncated);
    let limited = listCaptureDevices(1).unwrap();
    assert!(limited.records.len() <= 1);
    if devices.records.len() > 1 {
        assert!(limited.truncated);
    }
    assert!(
        devices
            .records
            .iter()
            .any(|device| device.name == "lo" && device.isLoopback)
    );
    for device in ["lo", "any"] {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let receiver = UdpSocket::bind(address).unwrap();
            let decoy = UdpSocket::bind(address).unwrap();
            receiver
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            decoy
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let sender = UdpSocket::bind(address).unwrap();
            let options = captureOptions {
                device: device.into(),
                filter: format!("udp dst port {}", receiver.local_addr().unwrap().port()),
                snapshotLength: 96,
                bufferBytes: 65536,
            };
            let fdCount = || std::fs::read_dir("/proc/self/fd").unwrap().count();
            let before = fdCount();
            for _ in 0..3 {
                let mut capture = openCapture(&options).unwrap();
                assert!(capture.pollPacket().unwrap().is_none());
                sender
                    .send_to(b"not-selected", decoy.local_addr().unwrap())
                    .unwrap();
                let mut received = [0; 1024];
                decoy.recv_from(&mut received).unwrap();
                let quiet = Instant::now();
                while quiet.elapsed() < Duration::from_millis(40) {
                    assert!(capture.pollPacket().unwrap().is_none());
                    std::thread::sleep(Duration::from_millis(2));
                }
                sender
                    .send_to(&[42; 512], receiver.local_addr().unwrap())
                    .unwrap();
                assert_eq!(receiver.recv_from(&mut received).unwrap().0, 512);
                let started = Instant::now();
                let mut seen = false;
                while started.elapsed() < Duration::from_secs(2) {
                    if let Some(packet) = capture.pollPacket().unwrap() {
                        assert_eq!(packet.capturedLength, 96);
                        assert!(packet.reportedLength >= 512);
                        assert_eq!(packet.data.len(), 96);
                        #[cfg(feature = "packetInfo")]
                        {
                            let snapshot = packet.decodeMetadata().unwrap();
                            assert!(snapshot.incompletePayload);
                            assert_eq!(
                                snapshot.metadata.sourceAddress,
                                sender.local_addr().unwrap().ip()
                            );
                            assert_eq!(
                                snapshot.metadata.destinationAddress,
                                receiver.local_addr().unwrap().ip()
                            );
                            assert_eq!(
                                snapshot.metadata.sourcePort,
                                Some(sender.local_addr().unwrap().port())
                            );
                            assert_eq!(
                                snapshot.metadata.destinationPort,
                                Some(receiver.local_addr().unwrap().port())
                            );
                        }

                        assert!(packet.timestamp.microseconds < 1_000_000);
                        assert!(packet.linkType >= 0);
                        seen = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
                assert!(
                    seen,
                    "No selected loopback packet observed: {:?}",
                    capture.getStatistics()
                );
                capture.getStatistics().unwrap();
                drop(capture);
                assert_eq!(fdCount(), before);
            }
            #[cfg(feature = "packetInfo")]
            {
                let mut complete = options.clone();
                complete.snapshotLength = 65535;
                let mut capture = openCapture(&complete).unwrap();
                sender
                    .send_to(&[42; 512], receiver.local_addr().unwrap())
                    .unwrap();
                receiver.recv_from(&mut [0; 1024]).unwrap();
                let started = Instant::now();
                loop {
                    if let Some(packet) = capture.pollPacket().unwrap() {
                        let snapshot = packet.decodeMetadata().unwrap();
                        assert!(!snapshot.incompletePayload);
                        let metadata = snapshot.metadata;
                        assert_eq!(metadata.sourceAddress, sender.local_addr().unwrap().ip());
                        assert_eq!(
                            metadata.destinationAddress,
                            receiver.local_addr().unwrap().ip()
                        );
                        assert_eq!(
                            metadata.sourcePort,
                            Some(sender.local_addr().unwrap().port())
                        );
                        assert_eq!(
                            metadata.destinationPort,
                            Some(receiver.local_addr().unwrap().port())
                        );
                        assert_eq!(metadata.ipProtocol, 17);
                        break;
                    }
                    assert!(
                        started.elapsed() < Duration::from_secs(2),
                        "Metadata packet was not delivered"
                    );
                    std::thread::sleep(Duration::from_millis(2));
                }
                drop(capture);
                assert_eq!(fdCount(), before);
            }
            let mut invalid = options.clone();
            invalid.filter = "invalid capture expression !@#$".into();
            assert!(openCapture(&invalid).is_err());
            assert_eq!(fdCount(), before);
            invalid.device = "nfqueue".into();
            let error = openCapture(&invalid).err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::NotFound);
        }
    }
}
