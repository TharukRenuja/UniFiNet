//! Process proxy variables and provider-tagged native settings; no automatic proxy policy.
#![allow(non_snake_case, non_camel_case_types)]
use std::{ffi::OsString, fmt, io};
#[derive(Clone, PartialEq, Eq)]
pub struct proxyVariable {
    /// External variable name queried; not a normalized proxy scheme.
    pub name: &'static str,
    /// Potentially sensitive raw data, including credentials or bypass domains.
    pub value: OsString,
}
impl fmt::Debug for proxyVariable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("proxyVariable")
            .field("name", &self.name)
            .field("value", &"[redacted]")
            .finish()
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct proxyEnvironment {
    pub provider: &'static str,
    /// Present variables only; empty values remain present. No precedence is inferred.
    pub variables: Vec<proxyVariable>,
}
/// Reads recognized proxy variables from this process, never another user's environment.
/// Preserves raw values, case conflicts and invalid/non-Unicode data rather than parsing URLs.
/// Windows environment names are case-insensitive, so only uppercase names are queried there.
/// This is not an atomic snapshot, effective routing policy, or a PAC/bypass evaluator.
/// Limits apply after each OS value is copied: 64 KiB/value and 256 KiB total encoded bytes.
/// No settings changes, network access, logging, authentication, or automatic proxy application.
pub fn readProxyEnvironment() -> io::Result<proxyEnvironment> {
    readWith(|name| std::env::var_os(name))
}
fn readWith(
    mut read: impl FnMut(&'static str) -> Option<OsString>,
) -> io::Result<proxyEnvironment> {
    #[cfg(windows)]
    let names = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"].as_slice();
    #[cfg(not(windows))]
    let names = [
        "http_proxy",
        "HTTP_PROXY",
        "https_proxy",
        "HTTPS_PROXY",
        "all_proxy",
        "ALL_PROXY",
        "no_proxy",
        "NO_PROXY",
    ]
    .as_slice();
    let mut variables = Vec::new();
    let mut total = 0;
    for &name in names {
        if let Some(value) = read(name) {
            let length = value.as_encoded_bytes().len();
            total += length;
            if length > 64 * 1024 || total > 256 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Proxy environment exceeds encoded byte limit",
                ));
            }
            variables.push(proxyVariable { name, value });
        }
    }
    Ok(proxyEnvironment {
        provider: "processEnvironment",
        variables,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn absenceEmptyAndRawSensitiveValuesStayDistinctAndRedacted() {
        assert!(readWith(|_| None).unwrap().variables.is_empty());
        let snapshot = readWith(|name| match name {
            "HTTP_PROXY" => Some(OsString::from("http://secret:password@proxy.invalid:8080")),
            "NO_PROXY" => Some(OsString::new()),
            _ => None,
        })
        .unwrap();
        assert_eq!(snapshot.variables.len(), 2);
        assert_eq!(snapshot.variables[1].value, OsString::new());
        let debug = format!("{snapshot:?}");
        assert!(debug.contains("[redacted]"));
        for secret in ["secret", "password", "proxy.invalid"] {
            assert!(!debug.contains(secret));
        }
        assert!(
            snapshot.variables[0]
                .value
                .as_encoded_bytes()
                .starts_with(b"http://secret:")
        );
    }
    #[test]
    fn boundedValuesRejectWithoutLeakingContents() {
        let error = readWith(|_| Some(OsString::from("x".repeat(65537)))).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(!error.to_string().contains("xxxx"));
        assert!(
            readWith(|name| (name == "HTTP_PROXY").then(|| OsString::from("x".repeat(65536))))
                .is_ok()
        );
        #[cfg(not(windows))]
        assert!(readWith(|_| Some(OsString::from("x".repeat(65536)))).is_err());
    }
    #[cfg(unix)]
    #[test]
    fn unixCaseConflictsAndNonUnicodeRemainRaw() {
        use std::os::unix::ffi::OsStringExt;
        let snapshot = readWith(|name| match name {
            "http_proxy" => Some(OsString::from_vec(vec![255, 0x41])),
            "HTTP_PROXY" => Some(OsString::from("different")),
            _ => None,
        })
        .unwrap();
        assert_eq!(snapshot.variables.len(), 2);
        assert_eq!(snapshot.variables[0].value.as_encoded_bytes(), &[255, 0x41]);
        assert_eq!(snapshot.variables[1].value, OsString::from("different"));
    }
}

/// Raw stored macOS server settings, including disabled or incomplete values.
#[derive(Clone, PartialEq, Eq)]
pub struct macosProxyServer {
    pub protocol: &'static str,
    pub enabled: Option<bool>,
    pub host: Option<String>,
    /// Raw stored port; zero is retained, not converted to a default port.
    pub port: Option<u16>,
}
impl fmt::Debug for macosProxyServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("macosProxyServer")
            .field("enabled", &self.enabled)
            .field("hostPresent", &self.host.is_some())
            .field("portPresent", &self.port.is_some())
            .field("values", &"[redacted]")
            .finish()
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct macosProxySettings {
    pub servers: Vec<macosProxyServer>,
    pub autoConfigEnabled: Option<bool>,
    pub autoConfigUrl: Option<String>,
    /// Stored script content is deliberately not returned or executed.
    pub autoConfigJavaScriptPresent: bool,
    pub autoDiscoveryEnabled: Option<bool>,
    pub excludeSimpleHostnames: Option<bool>,
    pub exceptions: Option<Vec<String>>,
    /// Nested scoped/service/supplemental dictionaries are not flattened.
    pub unhandledKeys: Vec<String>,
}
impl fmt::Debug for macosProxySettings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("macosProxySettings")
            .field("serverCount", &self.servers.len())
            .field("exceptionCount", &self.exceptions.as_ref().map(Vec::len))
            .field("unhandledKeyCount", &self.unhandledKeys.len())
            .field("values", &"[redacted]")
            .finish()
    }
}
/// Native provider status, distinct from POSIX errno or Windows error codes.
#[derive(Debug)]
pub struct proxyProviderError {
    pub provider: &'static str,
    pub nativeCode: i32,
}
impl fmt::Display for proxyProviderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} proxy read failed with native status {}",
            self.provider, self.nativeCode
        )
    }
}
impl std::error::Error for proxyProviderError {}
#[derive(Clone, PartialEq, Eq)]
pub struct gnomeProxyServer {
    pub protocol: &'static str,
    pub host: String,
    pub port: u16,
}
impl fmt::Debug for gnomeProxyServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("gnomeProxyServer")
            .field("values", &"[redacted]")
            .finish()
    }
}
/// Provider-evaluated GSettings values, which can include defaults/administrative policy.
#[derive(Clone, PartialEq, Eq)]
pub struct gnomeProxySettings {
    pub mode: String,
    pub useSameProxy: bool,
    pub autoConfigUrl: String,
    pub bypassHosts: Vec<String>,
    pub servers: Vec<gnomeProxyServer>,
    /// Stored flag only; no username/password is read.
    pub httpAuthenticationEnabled: bool,
}
impl fmt::Debug for gnomeProxySettings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("gnomeProxySettings")
            .field("serverCount", &self.servers.len())
            .field("bypassCount", &self.bypassHosts.len())
            .field("values", &"[redacted]")
            .finish()
    }
}
/// Provider-specific native evidence; not a normalized proxy decision for a URL.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub enum nativeProxyConfiguration {
    gnomeGSettings {
        settings: gnomeProxySettings,
    },
    macosDynamicStore {
        settings: macosProxySettings,
    },
    windowsCurrentUser {
        autoDetect: bool,
        nativeProxyList: Option<OsString>,
        nativeBypassList: Option<OsString>,
        autoConfigUrl: Option<OsString>,
    },
}
impl fmt::Debug for nativeProxyConfiguration {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::gnomeGSettings { settings } => formatter
                .debug_struct("gnomeGSettings")
                .field("settings", settings)
                .finish(),
            Self::macosDynamicStore { settings } => formatter
                .debug_struct("macosDynamicStore")
                .field("settings", settings)
                .finish(),
            Self::windowsCurrentUser {
                autoDetect,
                nativeProxyList,
                nativeBypassList,
                autoConfigUrl,
            } => formatter
                .debug_struct("windowsCurrentUser")
                .field("autoDetect", autoDetect)
                .field("nativeProxyListPresent", &nativeProxyList.is_some())
                .field("nativeBypassListPresent", &nativeBypassList.is_some())
                .field("autoConfigUrlPresent", &autoConfigUrl.is_some())
                .field("values", &"[redacted]")
                .finish(),
        }
    }
}
/// Reads provider-specific native proxy settings without PAC/WPAD execution or impersonation.
/// Windows reads WinHttpGetIEProxyConfigForCurrentUser in the caller's identity context;
/// a service is not treated as the logged-on desktop user. macOS reads the raw global
/// Dynamic Store entry, preserving errors rather than using normalized CopyProxies.
/// Other OSes are Unsupported.
/// String limits and raw-value representation remain provider-specific; no proxy is applied.
/// Synchronous with a cooperative deadline; use a worker because native calls can return late.
pub fn readProxyConfiguration(
    timeout: std::time::Duration,
) -> io::Result<nativeProxyConfiguration> {
    if timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Proxy timeout must be nonzero",
        ));
    }
    let deadline = std::time::Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Proxy deadline is not representable",
            )
        })?;
    super::timeout::remaining(deadline)?;
    #[cfg(windows)]
    {
        crate::platform::windows::readProxyConfiguration(deadline)
    }
    #[cfg(target_os = "macos")]
    {
        crate::platform::macos::readProxyConfiguration(deadline)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Native proxy settings provider unavailable for this OS",
        ))
    }
}

/// Explicit GNOME GSettings provider, separate from KDE, environment, and effective URL policy.
/// Requires gnomeProxy on Linux; other OSes return Unsupported. Reads no credentials or PAC code.
/// Sequential backend-evaluated values can include defaults and can race with changes.
/// Cooperative synchronous deadline; native backend calls can return late. Use a worker thread.
#[cfg(feature = "gnomeProxy")]
pub fn readGnomeProxyConfiguration(
    timeout: std::time::Duration,
) -> io::Result<nativeProxyConfiguration> {
    if timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Proxy timeout must be nonzero",
        ));
    }
    let deadline = std::time::Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Proxy deadline is not representable",
            )
        })?;
    super::timeout::remaining(deadline)?;
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::readGnomeProxyConfiguration(deadline)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "GNOME proxy provider unavailable for this OS",
        ))
    }
}
