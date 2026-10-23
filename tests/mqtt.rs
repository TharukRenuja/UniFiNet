#![cfg(feature = "mqtt")]
#![allow(non_snake_case)]
use std::{
    io::{Read, Write},
    net::TcpListener,
    time::Duration,
};
use unifinet::protocols::mqtt::{
    createMqttClient,
    rumqttc::{Event, Incoming, MqttOptions, QoS},
};
fn readPacket(stream: &mut impl Read) -> (u8, Vec<u8>) {
    let mut first = [0];
    stream.read_exact(&mut first).unwrap();
    let mut length = 0usize;
    let mut multiplier = 1;
    for index in 0..4 {
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        length += usize::from(byte[0] & 127) * multiplier;
        assert!(length <= 4096);
        if byte[0] & 128 == 0 {
            let mut body = vec![0; length];
            stream.read_exact(&mut body).unwrap();
            return (first[0], body);
        }
        assert!(index < 3);
        multiplier *= 128;
    }
    unreachable!()
}
#[test]
fn connectAndQosZeroPublish() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let broker = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let (kind, _) = readPacket(&mut stream);
        assert_eq!(kind, 0x10);
        stream.write_all(&[0x20, 2, 0, 0]).unwrap();
        let (kind, body) = readPacket(&mut stream);
        assert_eq!(kind, 0x30);
        assert_eq!(body, [0, 4, b't', b'e', b's', b't', 7, 8, 9]);
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (client, mut eventLoop) = createMqttClient(
            MqttOptions::new("fixture", address.ip().to_string(), address.port()),
            4,
            4096,
            1,
        )
        .unwrap();
        let event = tokio::time::timeout(Duration::from_secs(3), eventLoop.poll())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(event, Event::Incoming(Incoming::ConnAck(_))));
        client
            .try_publish("test", QoS::AtMostOnce, false, vec![7, 8, 9])
            .unwrap();
        for _ in 0..4 {
            let event = tokio::time::timeout(Duration::from_secs(3), eventLoop.poll())
                .await
                .unwrap()
                .unwrap();
            if matches!(
                event,
                Event::Outgoing(unifinet::protocols::mqtt::rumqttc::Outgoing::Publish(_))
            ) {
                break;
            }
        }
        broker.join().unwrap();
    });
}

#[cfg(feature = "mqttTls")]
#[test]
fn tlsTrustAndEncryptedConnect() {
    use std::sync::Arc;
    use unifinet::protocols::{
        mqtt::createMqttTlsClient,
        tls::rustls::{
            self, ClientConfig, RootCertStore, ServerConfig,
            pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
        },
    };
    for (trusted, versionFive) in [(false, false), (true, false), (false, true), (true, true)] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![
                    CertificateDer::from_pem_slice(include_bytes!("fixtures/localhost.pem"))
                        .unwrap(),
                ],
                PrivateKeyDer::from_pem_slice(include_bytes!("fixtures/localhost-key.pem"))
                    .unwrap(),
            )
            .unwrap();
        let broker = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let connection = rustls::ServerConnection::new(Arc::new(server)).unwrap();
            let mut tls = rustls::StreamOwned::new(connection, stream);
            if !trusted {
                let mut byte = [0];
                assert!(tls.read(&mut byte).is_err());
                return;
            }
            let (kind, _) = readPacket(&mut tls);
            assert_eq!(kind, 0x10);
            tls.write_all(if versionFive {
                &[0x20, 3, 0, 0, 0]
            } else {
                &[0x20, 2, 0, 0]
            })
            .unwrap();
            tls.flush().unwrap();
        });
        let mut roots = RootCertStore::empty();
        if trusted {
            roots
                .add(CertificateDer::from_pem_slice(include_bytes!("fixtures/ca.pem")).unwrap())
                .unwrap();
        }
        let client = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            if versionFive {
                use unifinet::protocols::mqtt::{createMqtt5TlsClient, rumqttc::v5};
                let (_client, mut eventLoop) = createMqtt5TlsClient(
                    v5::MqttOptions::new("fixture", "localhost", address.port()),
                    Arc::new(client),
                    4,
                    4096,
                    1,
                )
                .unwrap();
                let result = tokio::time::timeout(Duration::from_secs(3), eventLoop.poll())
                    .await
                    .unwrap();
                if trusted {
                    assert!(matches!(
                        result.unwrap(),
                        v5::Event::Incoming(v5::Incoming::ConnAck(_))
                    ));
                } else {
                    assert!(result.is_err());
                }
                return;
            }
            let (_client, mut eventLoop) = createMqttTlsClient(
                MqttOptions::new("fixture", "localhost", address.port()),
                Arc::new(client),
                4,
                4096,
                1,
            )
            .unwrap();
            let result = tokio::time::timeout(Duration::from_secs(3), eventLoop.poll())
                .await
                .unwrap();
            if trusted {
                assert!(matches!(
                    result.unwrap(),
                    Event::Incoming(Incoming::ConnAck(_))
                ));
            } else {
                assert!(result.is_err());
            }
        });
        broker.join().unwrap();
    }
}

#[test]
fn qosOneRequiresBrokerAcknowledgment() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let broker = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        assert_eq!(readPacket(&mut stream).0, 0x10);
        stream.write_all(&[0x20, 2, 0, 0]).unwrap();
        let (header, body) = readPacket(&mut stream);
        assert_eq!(header, 0x32);
        assert_eq!(&body[..6], &[0, 4, b't', b'e', b's', b't']);
        assert_ne!(&body[6..8], &[0, 0]);
        assert_eq!(&body[8..], &[7]);
        stream.write_all(&[0x40, 2, body[6], body[7]]).unwrap();
        let mut closed = [0];
        assert_eq!(stream.read(&mut closed).unwrap(), 0);
    });
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let (client, mut eventLoop) = unifinet::protocols::mqtt::createMqttClient(
                MqttOptions::new("ack-check", "127.0.0.1", port),
                2,
                4096,
                1,
            )
            .unwrap();
            assert!(matches!(
                tokio::time::timeout(Duration::from_secs(3), eventLoop.poll())
                    .await
                    .unwrap()
                    .unwrap(),
                Event::Incoming(Incoming::ConnAck(_))
            ));
            client
                .try_publish("test", QoS::AtLeastOnce, false, vec![7])
                .unwrap();
            let mut acknowledged = false;
            for _ in 0..4 {
                if matches!(
                    tokio::time::timeout(Duration::from_secs(3), eventLoop.poll())
                        .await
                        .unwrap()
                        .unwrap(),
                    Event::Incoming(Incoming::PubAck(_))
                ) {
                    acknowledged = true;
                    break;
                }
            }
            assert!(acknowledged);
        });
    broker.join().unwrap();
}

#[test]
fn subscriptionDeliversMessageAfterAcknowledgment() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let broker = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        assert_eq!(readPacket(&mut stream).0, 0x10);
        stream.write_all(&[0x20, 2, 0, 0]).unwrap();
        let (header, body) = readPacket(&mut stream);
        assert_eq!(header, 0x82);
        assert_ne!(&body[..2], &[0, 0]);
        assert_eq!(&body[2..], &[0, 4, b't', b'e', b's', b't', 0]);
        stream.write_all(&[0x90, 3, body[0], body[1], 0]).unwrap();
        stream
            .write_all(&[0x30, 7, 0, 4, b't', b'e', b's', b't', 42])
            .unwrap();
        let mut closed = [0];
        assert_eq!(stream.read(&mut closed).unwrap(), 0);
    });
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let (client, mut eventLoop) = createMqttClient(
                MqttOptions::new("subscription", "127.0.0.1", port),
                2,
                4096,
                1,
            )
            .unwrap();
            assert!(matches!(
                tokio::time::timeout(Duration::from_secs(3), eventLoop.poll())
                    .await
                    .unwrap()
                    .unwrap(),
                Event::Incoming(Incoming::ConnAck(_))
            ));
            client.try_subscribe("test", QoS::AtMostOnce).unwrap();
            let mut acknowledged = false;
            let mut delivered = false;
            for _ in 0..5 {
                match tokio::time::timeout(Duration::from_secs(3), eventLoop.poll())
                    .await
                    .unwrap()
                    .unwrap()
                {
                    Event::Incoming(Incoming::SubAck(_)) => acknowledged = true,
                    Event::Incoming(Incoming::Publish(message)) => {
                        assert!(acknowledged);
                        assert_eq!(message.topic, "test");
                        assert_eq!(message.payload.as_ref(), &[42]);
                        delivered = true;
                        break;
                    }
                    _ => {}
                }
            }
            assert!(delivered);
        });
    broker.join().unwrap();
}

#[test]
fn callerCanReconnectAfterPeerExit() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let broker = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            assert_eq!(readPacket(&mut stream).0, 0x10);
            stream.write_all(&[0x20, 2, 0, 0]).unwrap();
        }
    });
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let (_client, mut eventLoop) =
                createMqttClient(MqttOptions::new("recovery", "127.0.0.1", port), 2, 4096, 1)
                    .unwrap();
            for connection in 0..2 {
                assert!(matches!(
                    tokio::time::timeout(Duration::from_secs(3), eventLoop.poll())
                        .await
                        .unwrap()
                        .unwrap(),
                    Event::Incoming(Incoming::ConnAck(_))
                ));
                if connection == 0 {
                    assert!(
                        tokio::time::timeout(Duration::from_secs(3), eventLoop.poll())
                            .await
                            .unwrap()
                            .is_err()
                    );
                }
            }
        });
    broker.join().unwrap();
}

#[test]
fn deadlineAndDropCloseUnacknowledgedConnection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let broker = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        assert_eq!(readPacket(&mut stream).0, 0x10);
        let mut byte = [0];
        assert_eq!(stream.read(&mut byte).unwrap(), 0);
    });
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let (client, mut eventLoop) =
                createMqttClient(MqttOptions::new("deadline", "127.0.0.1", port), 2, 4096, 1)
                    .unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(200), eventLoop.poll())
                    .await
                    .is_err()
            );
            drop(eventLoop);
            drop(client);
        });
    broker.join().unwrap();
}

#[test]
fn invalidAndOversizedFramesFailBeforePayloadDelivery() {
    use unifinet::protocols::mqtt::rumqttc::{ConnectionError, StateError, mqttbytes::Error};
    for oversized in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let broker = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            assert_eq!(readPacket(&mut stream).0, 0x10);
            stream.write_all(&[0x20, 2, 0, 0]).unwrap();
            // Only a header: the oversized body is deliberately never sent.
            stream
                .write_all(if oversized { &[0x30, 65] } else { &[0, 0] })
                .unwrap();
            let mut closed = [0];
            assert_eq!(stream.read(&mut closed).unwrap(), 0);
        });
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let (client, mut eventLoop) = createMqttClient(
                    MqttOptions::new("invalid-frame", "127.0.0.1", port),
                    2,
                    64,
                    1,
                )
                .unwrap();
                assert!(matches!(
                    tokio::time::timeout(Duration::from_secs(3), eventLoop.poll())
                        .await
                        .unwrap()
                        .unwrap(),
                    Event::Incoming(Incoming::ConnAck(_))
                ));
                let error = tokio::time::timeout(Duration::from_secs(3), eventLoop.poll())
                    .await
                    .unwrap()
                    .unwrap_err();
                match (oversized, error) {
                    (
                        true,
                        ConnectionError::MqttState(StateError::Deserialization(
                            Error::PayloadSizeLimitExceeded(65),
                        )),
                    ) => {}
                    (
                        false,
                        ConnectionError::MqttState(StateError::Deserialization(
                            Error::InvalidPacketType(0),
                        )),
                    ) => {}
                    _ => panic!("Unexpected MQTT frame error category"),
                }
                drop(eventLoop);
                drop(client);
            });
        broker.join().unwrap();
    }
}

#[test]
fn mqttFiveNegotiatesLimitsAndPublishes() {
    use unifinet::protocols::mqtt::{createMqtt5Client, rumqttc::v5};
    use v5::mqttbytes::QoS as qos;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let broker = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let (header, body) = readPacket(&mut stream);
        assert_eq!(header, 0x10);
        assert_eq!(&body[..7], &[0, 4, b'M', b'Q', b'T', b'T', 5]);
        assert_eq!(&body[10..19], &[8, 0x21, 0, 2, 0x27, 0, 0, 0x10, 0]);
        stream.write_all(&[0x20, 3, 0, 0, 0]).unwrap();
        let (header, body) = readPacket(&mut stream);
        assert_eq!(header, 0x30);
        assert_eq!(&body, &[0, 4, b't', b'e', b's', b't', 0, 42]);
        let mut closed = [0];
        assert_eq!(stream.read(&mut closed).unwrap(), 0);
    });
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            assert!(
                createMqtt5Client(
                    v5::MqttOptions::new("invalid", "localhost", port),
                    0,
                    4096,
                    2
                )
                .is_err()
            );
            let (client, mut eventLoop) =
                createMqtt5Client(v5::MqttOptions::new("v5", "127.0.0.1", port), 2, 4096, 2)
                    .unwrap();
            assert!(matches!(
                tokio::time::timeout(Duration::from_secs(3), eventLoop.poll())
                    .await
                    .unwrap()
                    .unwrap(),
                v5::Event::Incoming(v5::Incoming::ConnAck(_))
            ));
            client
                .try_publish("test", qos::AtMostOnce, false, vec![42])
                .unwrap();
            let event = tokio::time::timeout(Duration::from_secs(3), eventLoop.poll())
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(event, v5::Event::Outgoing(_)));
        });
    broker.join().unwrap();
}
