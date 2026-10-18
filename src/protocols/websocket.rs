//! WebSocket through tungstenite, including native-root TLS for wss URLs.
#![allow(non_snake_case)]

pub use tungstenite::*;

/// Resource limits for sessions created with the native config-aware APIs.
/// I/O deadlines remain a property of the underlying stream/connection path.
pub fn boundedConfig() -> protocol::WebSocketConfig {
    protocol::WebSocketConfig::default()
        .max_message_size(Some(4 * 1024 * 1024))
        .max_frame_size(Some(1024 * 1024))
        .max_write_buffer_size(4 * 1024 * 1024)
}
