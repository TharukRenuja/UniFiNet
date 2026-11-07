//! Application-initiated protocols. Nothing connects or listens until explicitly called.
#[cfg(feature = "dns")]
pub mod dns;
#[cfg(feature = "http")]
pub mod http;
pub mod tcp;
pub mod udp;
#[cfg(feature = "websocket")]
pub mod websocket;

#[cfg(feature = "tls")]
pub mod tls;

#[cfg(feature = "quic")]
pub mod quic;

#[cfg(feature = "http3")]
pub mod http3;

#[cfg(feature = "localIpc")]
pub mod local;

#[cfg(feature = "transportAsync")]
pub mod asynchronous;

#[cfg(feature = "mqtt")]
pub mod mqtt;

#[cfg(feature = "smtp")]
pub mod smtp;

#[cfg(feature = "framing")]
pub mod framing;

#[cfg(feature = "imap")]
pub mod imap;

#[cfg(feature = "ssh")]
pub mod ssh;

#[cfg(feature = "sftp")]
pub mod sftp;

#[cfg(feature = "ftps")]
pub mod ftp;

#[cfg(feature = "macosXpc")]
pub mod xpc;
