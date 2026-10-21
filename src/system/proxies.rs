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

/// Provider-specific native evidence; not a normalized proxy decision for a URL.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub enum nativeProxyConfiguration {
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
/// Reads native current-user proxy settings without PAC/WPAD execution or impersonation.
/// Windows reads WinHttpGetIEProxyConfigForCurrentUser in the caller's identity context;
/// a service is not treated as the logged-on desktop user. Other OSes are Unsupported.
/// Native strings are bounded to 32768 UTF-16 units including terminators, raw values retained.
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
    #[cfg(not(windows))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Native proxy settings provider unavailable for this OS",
        ))
    }
}
