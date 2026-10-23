//! MQTT3.1.1 client/event-loop composition. No background task or implicit network activity.
#![allow(non_snake_case)]
pub use rumqttc;
use std::io;
/// Construct a native client and caller-driven event loop,without connecting.
/// The mqtt feature alone supports explicit plaintext transport;it does not supply TLS.
/// Polling owns network/reconnect behavior. Enqueue success is not broker acknowledgment.
/// Drive the event loop separately from awaited enqueues to avoid bounded-channel self-blocking.
/// Native options/events can contain credentials,payloads/topics;do not log their Debug output.
/// Native incoming limits count MQTT remaining length,excluding the fixed header.
/// Queue capacity bounds request count,not aggregate payload memory. Native packet limits
/// do not prevent callers allocating oversized requests before queue admission.
pub fn createMqttClient(
    mut options: rumqttc::MqttOptions,
    queueCapacity: usize,
    maxPacketBytes: usize,
    inflight: u16,
) -> io::Result<(rumqttc::AsyncClient, rumqttc::EventLoop)> {
    let (host, port) = options.broker_address();
    let clientId = options.client_id();
    let keepAlive = options.keep_alive();
    if queueCapacity == 0
        || queueCapacity > 1024
        || !(2..=1048576).contains(&maxPacketBytes)
        || inflight == 0
        || inflight > 1024
        || port == 0
        || host.is_empty()
        || host.len() > 253
        || host.chars().any(char::is_whitespace)
        || host.chars().any(char::is_control)
        || clientId.is_empty()
        || clientId.len() > 1024
        || clientId.chars().any(char::is_control)
        || (!keepAlive.is_zero()
            && (keepAlive.as_secs() == 0
                || keepAlive.as_secs() > 65535
                || keepAlive.subsec_nanos() != 0))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid MQTT connection or resource bounds",
        ));
    }
    options
        .set_max_packet_size(maxPacketBytes, maxPacketBytes)
        .set_inflight(inflight);
    Ok(rumqttc::AsyncClient::new(options, queueCapacity))
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn invalidBoundsBeforeConstruction() {
        for (queue, packet, inflight) in [
            (0, 100, 1),
            (1025, 100, 1),
            (1, 1, 1),
            (1, 1048577, 1),
            (1, 100, 0),
        ] {
            assert!(
                createMqttClient(
                    rumqttc::MqttOptions::new("test", "127.0.0.1", 1883),
                    queue,
                    packet,
                    inflight
                )
                .is_err()
            );
        }
        assert!(
            createMqttClient(rumqttc::MqttOptions::new("test", "127.0.0.1", 0), 1, 100, 1).is_err()
        );
    }
    #[test]
    fn constructionDoesNotRequireRuntimeOrBroker() {
        let (client, eventLoop) = createMqttClient(
            rumqttc::MqttOptions::new("test", "127.0.0.1", 1),
            1,
            1024,
            1,
        )
        .unwrap();
        drop((client, eventLoop));
    }
}

/// Construct an MQTT3.1.1 client with an explicit Rustls transport/configuration.
/// The broker host supplies TLS server identity;no plaintext downgrade is configured.
/// Use tls::createTlsConfig for system verification,or an explicitly trusted custom config.
/// No connection occurs until the caller polls the event loop. Trust/DNS/native work may block.
#[cfg(feature = "mqttTls")]
pub fn createMqttTlsClient(
    mut options: rumqttc::MqttOptions,
    config: std::sync::Arc<crate::protocols::tls::rustls::ClientConfig>,
    queueCapacity: usize,
    maxPacketBytes: usize,
    inflight: u16,
) -> io::Result<(rumqttc::AsyncClient, rumqttc::EventLoop)> {
    crate::protocols::tls::rustls::pki_types::ServerName::try_from(options.broker_address().0)
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid MQTT TLS server identity",
            )
        })?;
    options.set_transport(rumqttc::Transport::Tls(rumqttc::TlsConfiguration::Rustls(
        config,
    )));
    createMqttClient(options, queueCapacity, maxPacketBytes, inflight)
}
