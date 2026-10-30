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

/// The native role of a configured domain; roles do not predict final resolver policy.
#[cfg(feature = "systemDns")]
#[allow(non_camel_case_types)]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum dnsDomainRole {
    search,
    routing,
    adapterSuffix,
    defaultDomain,
    supplementalMatch,
}

/// Native error code from a framework with a separate error-code domain.
#[cfg(feature = "systemDns")]
#[allow(non_camel_case_types)]
#[derive(Debug)]
pub struct dnsProviderError {
    pub provider: &'static str,
    pub nativeCode: i32,
}
#[cfg(feature = "systemDns")]
impl std::fmt::Display for dnsProviderError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} error {}", self.provider, self.nativeCode)
    }
}
#[cfg(feature = "systemDns")]
impl std::error::Error for dnsProviderError {}

/// A provider's configured domain, preserving search versus routing-only evidence.
#[cfg(feature = "systemDns")]
#[allow(non_camel_case_types)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct dnsDomain {
    /// Opaque native provider record identifier, when supplied.
    pub providerScope: Option<String>,
    pub interfaceIndex: Option<u32>,
    pub name: String,
    pub role: dnsDomainRole,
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

/// A configured domain suffix matching a query name, ordered by suffix specificity.
#[cfg(feature = "systemDns")]
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct dnsDomainMatch {
    pub domainIndex: usize,
    pub matchedLabels: usize,
}
#[cfg(feature = "systemDns")]
fn validateDnsName(name: &str) -> io::Result<&str> {
    if name == "." {
        return Ok("");
    }
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > 253 || name.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid DNS name length",
        ));
    }
    if name
        .split('.')
        .any(|label| label.is_empty() || label.len() > 63)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid DNS label length",
        ));
    }
    Ok(name)
}
#[cfg(feature = "systemDns")]
impl dnsConfiguration {
    /// Returns configured suffix matches, most specific first. This is match evidence only:
    /// it does not select servers, reconcile interfaces/providers, or predict OS resolution.
    pub fn matchDomainSuffixes(&self, queryName: &str) -> io::Result<Vec<dnsDomainMatch>> {
        let queryName = validateDnsName(queryName)?.to_ascii_lowercase();
        let mut matches = Vec::new();
        for (domainIndex, domain) in self.domains.iter().enumerate() {
            let suffix = validateDnsName(&domain.name)?.to_ascii_lowercase();
            let matchesSuffix = suffix.is_empty()
                || queryName == suffix
                || queryName
                    .strip_suffix(&suffix)
                    .is_some_and(|prefix| prefix.ends_with('.') && !prefix.is_empty());
            if matchesSuffix {
                matches.push(dnsDomainMatch {
                    domainIndex,
                    matchedLabels: if suffix.is_empty() {
                        0
                    } else {
                        suffix.split('.').count()
                    },
                });
            }
        }
        matches.sort_by(|left, right| {
            right
                .matchedLabels
                .cmp(&left.matchedLabels)
                .then_with(|| left.domainIndex.cmp(&right.domainIndex))
        });
        Ok(matches)
    }
}

/// A suffix match across multiple provider snapshots. Provider/configuration identity is
/// preserved; equal-specificity matches are not resolved into a winning provider.
#[cfg(feature = "systemDns")]
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct dnsProviderDomainMatch {
    pub configurationIndex: usize,
    pub provider: &'static str,
    pub domainIndex: usize,
    pub matchedLabels: usize,
}
/// Matches one query against up to 256 provider snapshots, ranked by suffix specificity.
/// Ties retain all matching providers in input order; this does not predict resolver precedence.
#[cfg(feature = "systemDns")]
pub fn matchDnsDomainSuffixes(
    configurations: &[&dnsConfiguration],
    queryName: &str,
) -> io::Result<Vec<dnsProviderDomainMatch>> {
    let domainCount = configurations
        .iter()
        .try_fold(0usize, |count, configuration| {
            count.checked_add(configuration.domains.len())
        });
    if configurations.len() > 256 || domainCount.is_none_or(|count| count > 65536) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "DNS match needs at most 256 providers and 65536 domains",
        ));
    }
    let mut matches = Vec::new();
    for (configurationIndex, configuration) in configurations.iter().enumerate() {
        for matched in configuration.matchDomainSuffixes(queryName)? {
            matches.push(dnsProviderDomainMatch {
                configurationIndex,
                provider: configuration.provider,
                domainIndex: matched.domainIndex,
                matchedLabels: matched.matchedLabels,
            });
        }
    }
    matches.sort_by(|left, right| {
        right
            .matchedLabels
            .cmp(&left.matchedLabels)
            .then_with(|| left.configurationIndex.cmp(&right.configurationIndex))
            .then_with(|| left.domainIndex.cmp(&right.domainIndex))
    });
    Ok(matches)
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
    #[cfg(target_os = "macos")]
    {
        crate::platform::macos::getDnsConfiguration()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Configured DNS backend is not implemented for this OS",
    ))
}

#[cfg(all(test, feature = "systemDns"))]
mod domainMatchChecks {
    use super::*;

    #[test]
    fn matchesLabelBoundariesAndSortsBySpecificity() {
        let configuration = dnsConfiguration {
            provider: "fixture",
            servers: Vec::new(),
            fallbackServers: None,
            domains: vec![
                dnsDomain {
                    providerScope: None,
                    interfaceIndex: Some(1),
                    name: "example.com".to_owned(),
                    role: dnsDomainRole::search,
                    routeOnly: None,
                },
                dnsDomain {
                    providerScope: None,
                    interfaceIndex: Some(2),
                    name: "corp.example.com".to_owned(),
                    role: dnsDomainRole::routing,
                    routeOnly: Some(true),
                },
                dnsDomain {
                    providerScope: None,
                    interfaceIndex: None,
                    name: "ample.com".to_owned(),
                    role: dnsDomainRole::defaultDomain,
                    routeOnly: None,
                },
            ],
        };
        assert_eq!(
            configuration
                .matchDomainSuffixes("HOST.CORP.EXAMPLE.COM.")
                .unwrap()
                .iter()
                .map(|value| value.domainIndex)
                .collect::<Vec<_>>(),
            [1, 0]
        );
        assert!(
            configuration
                .matchDomainSuffixes("notexample.com")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            configuration
                .matchDomainSuffixes("host.ample.com")
                .unwrap()
                .iter()
                .map(|value| value.domainIndex)
                .collect::<Vec<_>>(),
            [2]
        );
    }

    #[test]
    fn matchesRootDomainAsCatchAllBelowSpecificSuffixes() {
        let configuration = dnsConfiguration {
            provider: "fixture",
            servers: Vec::new(),
            fallbackServers: None,
            domains: vec![
                dnsDomain {
                    providerScope: None,
                    interfaceIndex: Some(1),
                    name: ".".to_owned(),
                    role: dnsDomainRole::routing,
                    routeOnly: Some(true),
                },
                dnsDomain {
                    providerScope: None,
                    interfaceIndex: Some(2),
                    name: "corp.example.com".to_owned(),
                    role: dnsDomainRole::routing,
                    routeOnly: Some(true),
                },
            ],
        };

        let matches = configuration
            .matchDomainSuffixes("host.corp.example.com")
            .unwrap();
        assert_eq!(
            matches
                .iter()
                .map(|value| (value.domainIndex, value.matchedLabels))
                .collect::<Vec<_>>(),
            [(1, 3), (0, 0)]
        );
        assert_eq!(
            configuration
                .matchDomainSuffixes(".")
                .unwrap()
                .iter()
                .map(|value| (value.domainIndex, value.matchedLabels))
                .collect::<Vec<_>>(),
            [(0, 0)]
        );
        assert_eq!(
            configuration.matchDomainSuffixes("").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn preservesTiedMatchesAcrossProviders() {
        let first = dnsConfiguration {
            provider: "first",
            servers: Vec::new(),
            fallbackServers: None,
            domains: vec![dnsDomain {
                providerScope: None,
                interfaceIndex: Some(1),
                name: "corp.example.com".to_owned(),
                role: dnsDomainRole::routing,
                routeOnly: Some(true),
            }],
        };
        let second = dnsConfiguration {
            provider: "second",
            servers: Vec::new(),
            fallbackServers: None,
            domains: first.domains.clone(),
        };
        let matches = matchDnsDomainSuffixes(&[&first, &second], "host.corp.example.com").unwrap();
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].matchedLabels, matches[1].matchedLabels);
        assert_eq!(
            matches
                .iter()
                .map(|value| value.provider)
                .collect::<Vec<_>>(),
            ["first", "second"]
        );
    }

    #[test]
    fn rejectsMalformedNames() {
        let configuration = dnsConfiguration {
            provider: "fixture",
            servers: Vec::new(),
            fallbackServers: None,
            domains: Vec::new(),
        };
        assert_eq!(
            configuration
                .matchDomainSuffixes("a..example")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}

#[cfg(feature = "transportAsync")]
#[allow(non_camel_case_types)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct hostResolution {
    pub addresses: Vec<SocketAddr>,
    pub truncated: bool,
}
/// Resolves through Tokio's OS resolver on the caller's runtime, preserving order/duplicates.
/// The deadline bounds waiting, not the underlying blocking OS lookup: native work may
/// continue after cancellation and allocate its full result before this output limit.
/// No socket connection, explicit DNS server selection, cache or retry is added.
#[cfg(feature = "transportAsync")]
pub async fn resolveHostAsync(
    host: &str,
    port: u16,
    timeout: std::time::Duration,
    maxAddresses: usize,
) -> io::Result<hostResolution> {
    use std::time::Instant;
    if host.is_empty()
        || host.len() > 255
        || host.contains('\0')
        || !(1..=16384).contains(&maxAddresses)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected a bounded host and1..=16384 addresses",
        ));
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Resolution deadline must be positive and representable",
            )
        })?;
    let expired = || io::Error::new(io::ErrorKind::TimedOut, "OS resolution deadline expired");
    if Instant::now() >= deadline {
        return Err(expired());
    }
    let result = tokio::time::timeout_at(
        tokio::time::Instant::from_std(deadline),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| expired())?;
    if Instant::now() >= deadline {
        return Err(expired());
    }
    let mut addresses = result?;
    let output = addresses.by_ref().take(maxAddresses).collect();
    let truncated = addresses.next().is_some();
    if Instant::now() >= deadline {
        return Err(expired());
    }
    Ok(hostResolution {
        addresses: output,
        truncated,
    })
}

/// A provider's explicit per-interface DNS view, not an effective resolver prediction.
#[cfg(feature = "systemDns")]
#[allow(non_camel_case_types)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct dnsLinkConfiguration {
    pub interfaceIndex: u32,
    /// Whether this provider uses the interface for default DNS routing; not the IP default route.
    pub defaultRoute: bool,
    /// Provider configuration string; unknown future values and empty defaults are preserved.
    pub dnsOverTls: Option<String>,
    pub dnssec: Option<String>,
    /// Native capability observation, not proof a particular answer was DNSSEC-validated.
    pub dnssecSupported: Option<bool>,
    /// Provider-native active DNS/LLMNR/mDNS scope bits, including unknown bits.
    pub nativeScopesMask: Option<u64>,
    pub configuration: dnsConfiguration,
}

/// Reads resolved's existing Link object without activation, DNS queries or setting changes.
/// Linux currently supports this operation; other OS backends explicitly return Unsupported.
/// Blocking, with per-call native deadlines; interface reuse and concurrent changes can race.
#[cfg(feature = "systemDns")]
pub fn getDnsLinkConfiguration(interfaceIndex: u32) -> io::Result<dnsLinkConfiguration> {
    if interfaceIndex == 0 || interfaceIndex > i32::MAX as u32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "DNS link index must be positive and representable",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::getDnsLinkConfiguration(interfaceIndex)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Per-link DNS policy provider is unavailable on this OS",
        ))
    }
}
