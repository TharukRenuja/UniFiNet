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
    readWith(std::env::var_os)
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

/// A provider-returned raw candidate, including direct:// or credentials; no socket is opened.
#[derive(Clone, PartialEq, Eq)]
pub struct proxyCandidate {
    pub nativeUri: String,
}
impl fmt::Debug for proxyCandidate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("proxyCandidate")
            .field("nativeUri", &"[redacted]")
            .finish()
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct proxyResolution {
    pub provider: &'static str,
    pub nativeResolverType: String,
    /// Native order retained; no synthetic direct fallback, sorting, or deduplication.
    pub candidates: Vec<proxyCandidate>,
}
impl fmt::Debug for proxyResolution {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("proxyResolution")
            .field("provider", &self.provider)
            .field("candidateCount", &self.candidates.len())
            .field("values", &"[redacted]")
            .finish()
    }
}
/// Native error identity; message omitted because it can contain target/proxy credentials.
#[derive(Debug)]
pub struct proxyResolutionError {
    pub nativeDomain: String,
    pub nativeCode: i32,
}
impl fmt::Display for proxyResolutionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Native proxy resolution failed: {} ({})",
            self.nativeDomain, self.nativeCode
        )
    }
}
impl std::error::Error for proxyResolutionError {}
#[cfg(feature = "proxyResolve")]
fn proxyTarget(uri: &str) -> io::Result<url::Url> {
    if uri.len() > 8192 || uri.bytes().any(|value| value < 32 || value == 127) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Proxy target exceeds limit or has control characters",
        ));
    }
    let target = url::Url::parse(uri)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Invalid proxy target URL"))?;
    if target.host_str().is_none()
        || target.cannot_be_a_base()
        || !target.username().is_empty()
        || target.password().is_some()
        || target.as_str().len() > 8192
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Proxy target needs an absolute host URL without credentials",
        ));
    }
    Ok(target)
}
/// Active native per-URL resolution: providers may perform PAC/WPAD/DNS/network work.
/// Linux uses the GIO-selected resolver, not a promise of KDE/GNOME or universal policy.
/// Numeric/hostname URL is normalized but never dialled here. Inline credentials rejected.
/// Native calls are synchronous and not hard-cancellable; timeout rejects late results.
/// Use a worker. Does not change global proxy factories, apply candidates or log values.
#[cfg(feature = "proxyResolve")]
pub fn resolveProxyForUri(uri: &str, timeout: std::time::Duration) -> io::Result<proxyResolution> {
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
    let target = proxyTarget(uri)?;
    super::timeout::remaining(deadline)?;
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::resolveProxyForUri(target.as_str(), deadline)
    }
    #[cfg(target_os = "macos")]
    {
        crate::platform::macos::resolveProxyForUri(target.as_str(), deadline)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = target;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Native URL proxy resolution unavailable for this OS",
        ))
    }
}

#[cfg(all(test, feature = "proxyResolve"))]
mod resolutionChecks {
    use super::*;
    #[test]
    fn windowsProxyTargetRequiresHttpWithoutFragments() {
        assert_eq!(
            windowsProxyTarget("HTTPS://EXAMPLE.invalid/path")
                .unwrap()
                .as_str(),
            "https://example.invalid/path"
        );
        for target in ["file:///private", "https://example.invalid/#fragment"] {
            assert_eq!(
                windowsProxyTarget(target).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }
    #[test]
    fn targetParsingNormalizesWithoutLookingUpHosts() {
        assert_eq!(
            proxyTarget("HTTP://EXAMPLE.invalid:80/path?q=private")
                .unwrap()
                .as_str(),
            "http://example.invalid/path?q=private"
        );
        assert!(proxyTarget("https://:secret@target.invalid").is_err());
        assert!(proxyTarget("custom://target.invalid/path").is_ok());
    }
}

/// Raw WinHTTP result; lists use Windows syntax, not portable proxy-candidate URIs.
#[derive(Clone, PartialEq, Eq)]
pub struct windowsProxyResolution {
    pub nativeAccessType: u32,
    pub nativeProxyList: Option<OsString>,
    pub nativeBypassList: Option<OsString>,
}
impl fmt::Debug for windowsProxyResolution {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("windowsProxyResolution")
            .field("nativeAccessType", &self.nativeAccessType)
            .field("lists", &"[redacted]")
            .finish()
    }
}
/// Compatibility name for the explicit PAC helper's Windows-native result.
pub type windowsPacResolution = windowsProxyResolution;
#[cfg(feature = "proxyResolve")]
fn pacTarget(uri: &str) -> io::Result<url::Url> {
    let target = proxyTarget(uri)?;
    if !matches!(target.scheme(), "http" | "https") || target.fragment().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "PAC resolution requires HTTP(S) URLs without fragments",
        ));
    }
    Ok(target)
}
#[cfg(feature = "proxyResolve")]
fn windowsProxyTarget(uri: &str) -> io::Result<url::Url> {
    let target = proxyTarget(uri)?;
    if !matches!(target.scheme(), "http" | "https") || target.fragment().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Windows proxy resolution requires HTTP(S) URLs without fragments",
        ));
    }
    Ok(target)
}
/// Resolves the current Windows user's WinHTTP policy for one target URL.
/// May evaluate PAC or perform configured WPAD/DNS/network work; returns raw WinHTTP lists.
/// No target request is sent, no proxy is applied, and domain credentials are not auto-sent.
/// Synchronous native calls have cooperative deadlines; use a worker thread.
#[cfg(feature = "proxyResolve")]
pub fn resolveWindowsProxyForUri(
    uri: &str,
    timeout: std::time::Duration,
) -> io::Result<windowsProxyResolution> {
    let deadline = std::time::Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid Windows proxy resolution deadline",
            )
        })?;
    let target = windowsProxyTarget(uri)?;
    super::timeout::remaining(deadline)?;
    #[cfg(windows)]
    {
        crate::platform::windows::resolveSystemProxy(target.as_str(), deadline)
    }
    #[cfg(not(windows))]
    {
        let _ = target;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows URL proxy resolution unavailable",
        ))
    }
}
/// Explicit WinHTTP PAC evaluation, potentially fetching script and performing DNS/network work.
/// Authorize both target and PAC URL. No WPAD, auto-logon, proxy application or global changes.
/// Returned native lists retain null/empty/unknown access type; no synthetic direct fallback.
/// Synchronous native work is not hard-cancellable; positive session timeouts and late-success
/// rejection are cooperative. Use a supervised worker; native failures retain their OS codes.
#[cfg(feature = "proxyResolve")]
pub fn resolveWindowsPacForUri(
    uri: &str,
    pacUri: &str,
    timeout: std::time::Duration,
) -> io::Result<windowsPacResolution> {
    let deadline = std::time::Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid PAC resolution deadline",
            )
        })?;
    let target = pacTarget(uri)?;
    let pac = pacTarget(pacUri)?;
    super::timeout::remaining(deadline)?;
    #[cfg(windows)]
    {
        crate::platform::windows::resolvePac(target.as_str(), pac.as_str(), deadline)
    }
    #[cfg(not(windows))]
    {
        let _ = (target, pac);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows PAC resolution unavailable",
        ))
    }
}
#[cfg(all(test, feature = "proxyResolve"))]
mod pacChecks {
    use super::*;
    use std::time::Duration;
    #[test]
    fn explicitPacValidationAndRawResultsStayPrivate() {
        assert_eq!(
            pacTarget("HTTPS://EXAMPLE.invalid:443/pac")
                .unwrap()
                .as_str(),
            "https://example.invalid/pac"
        );
        for value in [
            "file:///private/pac",
            "ftp://example.invalid/pac",
            "http://user:secret@example.invalid/pac",
            "http://example.invalid/pac#private",
            "relative",
            "http://example.invalid/\0",
        ] {
            for (target, pac) in [
                (value, "https://example.invalid/pac"),
                ("https://target.invalid/", value),
            ] {
                assert_eq!(
                    resolveWindowsPacForUri(target, pac, Duration::from_secs(1))
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::InvalidInput
                );
            }
        }
        for timeout in [Duration::ZERO, Duration::MAX] {
            assert_eq!(
                resolveWindowsPacForUri(
                    "https://target.invalid/",
                    "https://example.invalid/pac",
                    timeout
                )
                .unwrap_err()
                .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        let result = windowsPacResolution {
            nativeAccessType: 999,
            nativeProxyList: Some("secret:password@private.invalid:8080".into()),
            nativeBypassList: Some(OsString::new()),
        };
        assert_eq!(result.nativeAccessType, 999);
        assert_eq!(result.nativeBypassList, Some(OsString::new()));
        for private in ["secret", "password", "private.invalid"] {
            assert!(!format!("{result:?}").contains(private));
        }
        #[cfg(not(windows))]
        assert_eq!(
            resolveWindowsPacForUri(
                "https://target.invalid/",
                "https://example.invalid/pac",
                Duration::from_secs(1)
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::Unsupported
        );
    }
}

/// Returns the GIO-selected native resolver type on Linux, without submitting a URL lookup.
/// Selection can initialize installed provider modules; synchronous initialization has no deadline.
/// A type name is provider evidence, not proof of KDE settings precedence or effective app policy.
/// Other OSes return Unsupported. No settings changes or resolver lookup are performed here.
#[cfg(feature = "proxyResolve")]
pub fn readProxyResolverType() -> io::Result<String> {
    #[cfg(target_os = "linux")]
    {
        Ok(crate::platform::linux::readProxyResolverType())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "GIO resolver inspection unavailable for this OS",
        ))
    }
}
