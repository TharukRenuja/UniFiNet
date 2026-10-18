//! System name resolution, not DNS server configuration or a raw DNS client.
#![allow(non_snake_case)]

use std::{
    io,
    net::{SocketAddr, ToSocketAddrs},
};

/// Resolves a host name or IP literal with the supplied port through the OS resolver.
///
/// Address order and duplicates are preserved. Errors retain std::io::Error details.
/// This call can block and host-name resolution may contact configured name services.
/// It does not connect to the returned addresses, change DNS settings or promise a
/// deadline/cancellation mechanism. Do not run it on a GUI event thread.
pub fn resolveHost(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    if host.is_empty() || host.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Host must be nonempty and contain no NUL",
        ));
    }
    // shortcut: OS resolution has no portable deadline; use a cancellable resolver when required.
    (host, port).to_socket_addrs().map(Iterator::collect)
}

/// A configured DNS endpoint. Interface indices are transient and scope IPv6 peers.
#[cfg(feature = "systemDns")]
#[allow(non_camel_case_types)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct dnsServer {
    /// Opaque native provider record identifier, when supplied.
    pub providerScope: Option<String>,
    pub interfaceIndex: Option<u32>,
    pub address: std::net::IpAddr,
    /// Explicit native IPv6 socket scope, if reported; otherwise use interface evidence.
    pub scopeId: Option<u32>,
    /// None means not reported; Some(0) retains the provider's automatic/default port.
    pub port: Option<u16>,
    pub tlsServerName: Option<String>,
}

/// A provider's configured domain, preserving search versus routing-only evidence.
#[cfg(feature = "systemDns")]
#[allow(non_camel_case_types)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct dnsDomain {
    /// Opaque native provider record identifier, when supplied.
    pub providerScope: Option<String>,
    pub interfaceIndex: Option<u32>,
    pub name: String,
    /// None means this provider does not report whether it is routing-only.
    pub routeOnly: Option<bool>,
}

/// A DNS provider's view, not a complete prediction of OS/application resolution.
#[cfg(feature = "systemDns")]
#[allow(non_camel_case_types)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct dnsConfiguration {
    pub provider: &'static str,
    pub servers: Vec<dnsServer>,
    /// None means not reported; Some(empty) means the provider reported none.
    pub fallbackServers: Option<Vec<dnsServer>>,
    pub domains: Vec<dnsDomain>,
}

/// Reads configured DNS through a native provider without changing settings or querying DNS.
/// Blocking: call from a worker thread. Provider errors retain their native source.
/// Linux currently requires an already-running systemd-resolved with DNSEx properties.
#[cfg(feature = "systemDns")]
pub fn getDnsConfiguration() -> io::Result<dnsConfiguration> {
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::getDnsConfiguration()
    }
    #[cfg(target_os = "windows")]
    {
        crate::platform::windows::getDnsConfiguration()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Configured DNS backend is not implemented for this OS",
    ))
}
