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

/// One NetworkManager DNS source. Its priority is native relative priority; lower values rank
/// ahead of higher ones. It is not sufficient to predict the resolver's effective decision.
#[cfg(all(feature = "systemDns", target_os = "linux"))]
#[allow(non_camel_case_types)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct networkManagerDnsEntry {
    pub priority: i32,
    pub interface: Option<String>,
    pub vpn: Option<bool>,
    pub servers: Vec<std::net::IpAddr>,
}

/// NetworkManager's DNS manager snapshot, separate from resolved and resolv.conf views.
#[cfg(all(feature = "systemDns", target_os = "linux"))]
#[allow(non_camel_case_types)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct networkManagerDnsConfiguration {
    pub mode: String,
    pub rcManager: String,
    pub entries: Vec<networkManagerDnsEntry>,
}

/// Priority ordering for NetworkManager's aggregate `dns=default` entries.
#[cfg(all(feature = "systemDns", target_os = "linux"))]
#[allow(non_camel_case_types)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct networkManagerDefaultDnsPlan {
    /// Indices into `networkManagerDnsConfiguration::entries`, lowest priority value first.
    /// Equal priorities retain the native snapshot order.
    pub orderedEntryIndices: Vec<usize>,
    /// Entries excluded because a negative priority selected a stricter lowest-priority set.
    pub excludedEntryIndices: Vec<usize>,
    pub negativePriorityExclusion: bool,
}

/// DNS settings reported by one active NetworkManager IP configuration. Domain strings remain
/// native values; a leading `~` marks a routing-only domain on providers that use that syntax.
#[cfg(all(feature = "systemDns", target_os = "linux"))]
#[allow(non_camel_case_types)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct networkManagerConnectionDnsFamily {
    pub priority: i32,
    pub domains: Vec<String>,
    pub searches: Vec<String>,
}

/// DNS evidence from one currently active NetworkManager connection. The object path is
/// temporary and may change after disconnect/reconnect; this is not a persistent profile ID.
#[cfg(all(feature = "systemDns", target_os = "linux"))]
#[allow(non_camel_case_types)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct networkManagerActiveDnsConnection {
    pub activeConnectionPath: String,
    /// Native NetworkManager state code; DNS config is read only for the activated state (2).
    pub state: u32,
    pub devicePaths: Vec<String>,
    pub vpn: bool,
    /// Whether this active connection owns NetworkManager's default IPv4 route.
    pub defaultIpv4: bool,
    /// Whether this active connection owns NetworkManager's default IPv6 route.
    pub defaultIpv6: bool,
    pub ipv4: Option<networkManagerConnectionDnsFamily>,
    pub ipv6: Option<networkManagerConnectionDnsFamily>,
}

/// Bounded active-connection DNS evidence. Separate D-Bus reads can race with network changes.
#[cfg(all(feature = "systemDns", target_os = "linux"))]
#[allow(non_camel_case_types)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct networkManagerActiveDnsSnapshot {
    pub connections: Vec<networkManagerActiveDnsConnection>,
    pub truncated: bool,
}

/// NetworkManager DNS scope used as candidate evidence for a query name.
#[cfg(all(feature = "systemDns", target_os = "linux"))]
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum networkManagerDnsCandidateSource {
    domain,
    search,
    defaultRoute,
}

/// Whether the configured NetworkManager DNS mode is documented to support connection split DNS.
#[cfg(all(feature = "systemDns", target_os = "linux"))]
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum networkManagerSplitDnsSupport {
    supported,
    unsupported,
    unknown,
}

#[cfg(all(feature = "systemDns", target_os = "linux"))]
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum networkManagerDnsAddressFamily {
    ipv4,
    ipv6,
}

/// One active connection that has a configured DNS domain matching the requested name.
#[cfg(all(feature = "systemDns", target_os = "linux"))]
#[allow(non_camel_case_types)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct networkManagerDnsCandidate {
    pub connectionIndex: usize,
    pub family: networkManagerDnsAddressFamily,
    pub source: networkManagerDnsCandidateSource,
    /// Original NetworkManager value, including `~` for route-only domains.
    pub domain: Option<String>,
    pub matchedLabels: usize,
    /// Raw active IP-config priority; zero may resolve to a global or VPN/device default.
    pub priority: i32,
    pub vpn: bool,
    pub defaultRoute: bool,
    pub routeOnly: bool,
}

/// Candidate scopes, not a prediction of which resolver or server will answer.
#[cfg(all(feature = "systemDns", target_os = "linux"))]
#[allow(non_camel_case_types)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct networkManagerDnsCandidatePlan {
    pub mode: String,
    pub splitDnsSupport: networkManagerSplitDnsSupport,
    pub candidates: Vec<networkManagerDnsCandidate>,
    pub snapshotTruncated: bool,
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
pub(crate) fn validateDnsName(name: &str) -> io::Result<&str> {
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

/// Reads the Linux `/etc/resolv.conf` nameserver/search view without changing settings.
/// This is distinct from the systemd-resolved snapshot and may contain only a local stub.
/// Blocking file I/O; non-Linux platforms return Unsupported.
#[cfg(feature = "systemDns")]
pub fn readResolvConfConfiguration() -> io::Result<dnsConfiguration> {
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::readResolvConfConfiguration()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Linux resolv.conf provider is unavailable on this OS",
        ))
    }
}

/// Reads NetworkManager's current DNS manager entries without changing configuration.
/// The snapshot retains native priorities and VPN/interface evidence; NetworkManager does not
/// expose routing domains in this property, so this is not a split-DNS or effective-policy plan.
#[cfg(all(feature = "systemDns", target_os = "linux"))]
pub fn getNetworkManagerDnsConfiguration() -> io::Result<networkManagerDnsConfiguration> {
    crate::platform::linux::getNetworkManagerDnsConfiguration()
}

/// Reads the current macOS network location's user-specified service order.
/// None means no current location or no specified order. Service identifiers can be matched
/// to Dynamic Store provider scopes; this order does not establish DNS resolver precedence.
#[cfg(feature = "systemDns")]
pub fn getMacosDnsServiceOrder() -> io::Result<Option<Vec<String>>> {
    #[cfg(target_os = "macos")]
    {
        crate::platform::macos::getDnsServiceOrder()
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "macOS service order requires macOS",
        ))
    }
}

/// Runtime macOS DNS scope candidates, retaining indices into the supplied snapshot.
/// Stored Setup records are excluded. This is partial scoping evidence, not a resolver winner.
#[cfg(feature = "systemDns")]
#[allow(non_camel_case_types)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct macosDnsScopePlan {
    pub serverIndices: Vec<usize>,
    pub supplementalMatch: bool,
}
/// Selects longest matching runtime supplemental scopes; otherwise returns runtime scopes
/// without supplemental domains. Service order only orders equal candidates as preference
/// evidence. Native resolver search_order, reachability and interface scoping remain unknown.
#[cfg(feature = "systemDns")]
pub fn planMacosDnsScopes(
    configuration: &dnsConfiguration,
    queryName: &str,
    serviceOrder: &[String],
) -> io::Result<macosDnsScopePlan> {
    use std::collections::{HashMap, HashSet};
    if configuration.provider != "macosDynamicStore"
        || configuration.servers.len() > 16384
        || configuration.domains.len() > 16384
        || serviceOrder.len() > 4096
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid macOS DNS planning snapshot",
        ));
    }
    let mut positions = HashMap::new();
    for (position, id) in serviceOrder.iter().enumerate() {
        if id.is_empty()
            || id.len() > 255
            || id.contains(['\0', '/'])
            || positions.insert(id.as_str(), position).is_some()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid service order",
            ));
        }
    }
    let runtime = |scope: &str| scope.starts_with("State:/Network/") && scope.ends_with("/DNS");
    let supplemental: HashSet<_> = configuration
        .domains
        .iter()
        .filter(|domain| domain.role == dnsDomainRole::supplementalMatch)
        .filter_map(|domain| domain.providerScope.as_deref())
        .filter(|scope| runtime(scope))
        .collect();
    let matches = configuration.matchDomainSuffixes(queryName)?;
    let mut best = None;
    let mut scopes = HashSet::new();
    for matched in matches {
        let domain = &configuration.domains[matched.domainIndex];
        let Some(scope) = domain
            .providerScope
            .as_deref()
            .filter(|scope| runtime(scope))
        else {
            continue;
        };
        if domain.role != dnsDomainRole::supplementalMatch {
            continue;
        }
        if best.is_some_and(|labels| matched.matchedLabels < labels) {
            continue;
        }
        best = Some(matched.matchedLabels);
        scopes.insert(scope);
    }
    let mut serverIndices: Vec<_> = configuration
        .servers
        .iter()
        .enumerate()
        .filter_map(|(index, server)| {
            let scope = server.providerScope.as_deref()?;
            (runtime(scope)
                && if best.is_some() {
                    scopes.contains(scope)
                } else {
                    !supplemental.contains(scope)
                })
            .then_some(index)
        })
        .collect();
    serverIndices.sort_by_key(|index| {
        configuration.servers[*index]
            .providerScope
            .as_deref()
            .and_then(|scope| scope.strip_prefix("State:/Network/Service/"))
            .and_then(|scope| scope.strip_suffix("/DNS"))
            .and_then(|id| positions.get(id).copied())
            .unwrap_or(usize::MAX)
    });
    Ok(macosDnsScopePlan {
        serverIndices,
        supplementalMatch: best.is_some(),
    })
}

/// Orders aggregate NetworkManager DNS entries for `dns=default` mode.
/// A negative priority excludes entries with numerically greater priorities. This is not a
/// server-response prediction; equal-priority route-metric ordering and per-server fallback
/// behavior remain native resolver decisions. Split-DNS modes use per-domain planning instead.
#[cfg(all(feature = "systemDns", target_os = "linux"))]
pub fn planNetworkManagerDefaultDnsEntries(
    configuration: &networkManagerDnsConfiguration,
) -> io::Result<networkManagerDefaultDnsPlan> {
    if configuration.mode.len() > 255
        || configuration.mode.contains('\0')
        || configuration.entries.len() > 256
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid or excessive NetworkManager DNS configuration",
        ));
    }
    if configuration.mode != "default" {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Aggregate DNS priority planning requires NetworkManager dns=default mode",
        ));
    }
    let negativePriorityExclusion = configuration.entries.iter().any(|entry| entry.priority < 0);
    let lowestPriority = configuration
        .entries
        .iter()
        .map(|entry| entry.priority)
        .min();
    let mut orderedEntryIndices: Vec<_> = configuration
        .entries
        .iter()
        .enumerate()
        .filter_map(|(index, entry)| {
            (!negativePriorityExclusion || Some(entry.priority) == lowestPriority).then_some(index)
        })
        .collect();
    orderedEntryIndices.sort_by_key(|index| configuration.entries[*index].priority);
    let mut excludedEntryIndices: Vec<_> = (0..configuration.entries.len())
        .filter(|index| !orderedEntryIndices.contains(index))
        .collect();
    excludedEntryIndices.sort_unstable();
    Ok(networkManagerDefaultDnsPlan {
        orderedEntryIndices,
        excludedEntryIndices,
        negativePriorityExclusion,
    })
}

/// Reads active NetworkManager connection DNS domains/searches with at most `maxConnections`
/// results (1..=16). The per-connection objects are queried sequentially and can change during
/// collection; this is evidence, not an atomic snapshot or effective-resolution prediction.
#[cfg(all(feature = "systemDns", target_os = "linux"))]
pub fn getNetworkManagerActiveDnsConfigurations(
    maxConnections: usize,
) -> io::Result<networkManagerActiveDnsSnapshot> {
    if !(1..=16).contains(&maxConnections) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "NetworkManager connection limit must be 1..=16",
        ));
    }
    crate::platform::linux::getNetworkManagerActiveDnsConfigurations(maxConnections)
}

#[cfg(all(feature = "systemDns", target_os = "linux"))]
fn networkManagerDomainSuffixMatch(
    queryName: &str,
    value: &str,
) -> io::Result<Option<(usize, bool)>> {
    let (value, routeOnly) = value
        .strip_prefix('~')
        .map_or((value, false), |domain| (domain, true));
    let suffix = validateDnsName(value)?.to_ascii_lowercase();
    let matches = suffix.is_empty()
        || queryName == suffix
        || queryName
            .strip_suffix(&suffix)
            .is_some_and(|prefix| prefix.ends_with('.') && !prefix.is_empty());
    Ok(matches.then(|| {
        (
            if suffix.is_empty() {
                0
            } else {
                suffix.split('.').count()
            },
            routeOnly,
        )
    }))
}

#[cfg(all(feature = "systemDns", target_os = "linux"))]
fn networkManagerDomainKey(value: &str) -> io::Result<String> {
    let value = value.strip_prefix('~').unwrap_or(value);
    Ok(validateDnsName(value)?.to_ascii_lowercase())
}

#[cfg(all(feature = "systemDns", target_os = "linux"))]
fn applyNetworkManagerSplitDnsPrecedence(
    candidates: &mut Vec<networkManagerDnsCandidate>,
) -> io::Result<()> {
    use std::collections::{HashMap, HashSet};

    let mut candidatesWithKeys: Vec<_> = candidates
        .drain(..)
        .map(|candidate| {
            let domain = candidate
                .domain
                .as_deref()
                .map(networkManagerDomainKey)
                .transpose()?;
            Ok((candidate, domain))
        })
        .collect::<io::Result<_>>()?;
    let mut priorities = HashMap::new();
    for (candidate, domain) in &candidatesWithKeys {
        let Some(domain) = domain else {
            continue;
        };
        let key = (candidate.family, domain.clone());
        let entry = priorities.entry(key).or_insert((true, candidate.priority));
        entry.0 &= candidate.priority != 0;
        entry.1 = entry.1.min(candidate.priority);
    }
    candidatesWithKeys.retain(|(candidate, domain)| {
        let Some(domain) = domain else {
            return true;
        };
        let key = (candidate.family, domain.clone());
        priorities
            .get(&key)
            .is_none_or(|(known, best)| !known || candidate.priority == *best)
    });

    let mut negativeParents: HashMap<(networkManagerDnsAddressFamily, String), HashSet<usize>> =
        HashMap::new();
    for (candidate, domain) in candidatesWithKeys
        .iter()
        .filter(|(candidate, _)| candidate.priority < 0)
    {
        let Some(domain) = domain else {
            continue;
        };
        negativeParents
            .entry((candidate.family, domain.clone()))
            .or_default()
            .insert(candidate.connectionIndex);
    }
    candidatesWithKeys.retain(|(candidate, domain)| {
        let Some(domain) = domain else {
            return true;
        };
        let mut suffix = domain.as_str();
        while let Some((_, parent)) = suffix.split_once('.') {
            if negativeParents
                .get(&(candidate.family, parent.to_owned()))
                .is_some_and(|connections| {
                    connections
                        .iter()
                        .any(|connection| *connection != candidate.connectionIndex)
                })
            {
                return false;
            }
            suffix = parent;
        }
        !negativeParents
            .get(&(candidate.family, String::new()))
            .is_some_and(|connections| {
                connections
                    .iter()
                    .any(|connection| *connection != candidate.connectionIndex)
            })
    });
    *candidates = candidatesWithKeys
        .into_iter()
        .map(|(candidate, _)| candidate)
        .collect();
    Ok(())
}

/// Returns matching NetworkManager connection scopes for a query name, most-specific suffix
/// first. In documented split-DNS modes, applies explicit same-domain priority selection and
/// negative-priority parent shadowing. If a priority is zero, candidates for that domain are
/// retained because the active value depends on global/provider defaults. If no domain matches,
/// returns active DNS connections owning a default route. This does not normalize priorities,
/// apply global DNS overrides, expand search names or predict a resolver winner.
/// This uses only already-collected snapshots and performs no DNS query or system change.
#[cfg(all(feature = "systemDns", target_os = "linux"))]
pub fn planNetworkManagerDnsCandidates(
    configuration: &networkManagerDnsConfiguration,
    active: &networkManagerActiveDnsSnapshot,
    queryName: &str,
) -> io::Result<networkManagerDnsCandidatePlan> {
    if configuration.mode.len() > 255
        || configuration.mode.contains('\0')
        || active.connections.len() > 16
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid or excessive NetworkManager DNS planning input",
        ));
    }
    let queryName = validateDnsName(queryName)?.to_ascii_lowercase();
    let splitDnsSupport = match configuration.mode.as_str() {
        "dnsmasq" | "systemd-resolved" => networkManagerSplitDnsSupport::supported,
        "default" | "none" => networkManagerSplitDnsSupport::unsupported,
        _ => networkManagerSplitDnsSupport::unknown,
    };
    let mut candidates = Vec::new();
    for (connectionIndex, connection) in active.connections.iter().enumerate() {
        if connection.state != 2 {
            continue;
        }
        for (family, dns, defaultRoute) in [
            (
                networkManagerDnsAddressFamily::ipv4,
                connection.ipv4.as_ref(),
                connection.defaultIpv4,
            ),
            (
                networkManagerDnsAddressFamily::ipv6,
                connection.ipv6.as_ref(),
                connection.defaultIpv6,
            ),
        ] {
            let Some(dns) = dns else {
                continue;
            };
            if dns.domains.len() > 256 || dns.searches.len() > 256 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "NetworkManager DNS planner domain limit exceeded",
                ));
            }
            for (values, source) in [
                (
                    dns.domains.as_slice(),
                    networkManagerDnsCandidateSource::domain,
                ),
                (
                    dns.searches.as_slice(),
                    networkManagerDnsCandidateSource::search,
                ),
            ] {
                for value in values {
                    if let Some((matchedLabels, routeOnly)) =
                        networkManagerDomainSuffixMatch(&queryName, value)?
                    {
                        candidates.push(networkManagerDnsCandidate {
                            connectionIndex,
                            family,
                            source,
                            domain: Some(value.clone()),
                            matchedLabels,
                            priority: dns.priority,
                            vpn: connection.vpn,
                            defaultRoute,
                            routeOnly,
                        });
                    }
                }
            }
        }
    }
    if candidates.is_empty() && splitDnsSupport == networkManagerSplitDnsSupport::supported {
        for (connectionIndex, connection) in active.connections.iter().enumerate() {
            if connection.state != 2 {
                continue;
            }
            for (family, dns, defaultRoute) in [
                (
                    networkManagerDnsAddressFamily::ipv4,
                    connection.ipv4.as_ref(),
                    connection.defaultIpv4,
                ),
                (
                    networkManagerDnsAddressFamily::ipv6,
                    connection.ipv6.as_ref(),
                    connection.defaultIpv6,
                ),
            ] {
                let Some(dns) = dns else {
                    continue;
                };
                if defaultRoute {
                    candidates.push(networkManagerDnsCandidate {
                        connectionIndex,
                        family,
                        source: networkManagerDnsCandidateSource::defaultRoute,
                        domain: None,
                        matchedLabels: 0,
                        priority: dns.priority,
                        vpn: connection.vpn,
                        defaultRoute,
                        routeOnly: false,
                    });
                }
            }
        }
    }
    if splitDnsSupport == networkManagerSplitDnsSupport::supported {
        applyNetworkManagerSplitDnsPrecedence(&mut candidates)?;
    }
    candidates.sort_by_key(|candidate| std::cmp::Reverse(candidate.matchedLabels));
    Ok(networkManagerDnsCandidatePlan {
        mode: configuration.mode.clone(),
        splitDnsSupport,
        candidates,
        snapshotTruncated: active.truncated,
    })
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

    #[cfg(target_os = "linux")]
    fn networkManagerConnectionFixture(
        id: &str,
        priority: i32,
        domains: &[&str],
    ) -> networkManagerActiveDnsConnection {
        networkManagerActiveDnsConnection {
            activeConnectionPath: format!("/org/freedesktop/NetworkManager/ActiveConnection/{id}"),
            state: 2,
            devicePaths: Vec::new(),
            vpn: false,
            defaultIpv4: false,
            defaultIpv6: false,
            ipv4: Some(networkManagerConnectionDnsFamily {
                priority,
                domains: domains.iter().map(|domain| (*domain).to_owned()).collect(),
                searches: Vec::new(),
            }),
            ipv6: None,
        }
    }

    #[cfg(target_os = "linux")]
    fn networkManagerSplitDnsFixture() -> networkManagerDnsConfiguration {
        networkManagerDnsConfiguration {
            mode: "systemd-resolved".to_owned(),
            rcManager: "unmanaged".to_owned(),
            entries: Vec::new(),
        }
    }

    #[cfg(target_os = "linux")]
    fn networkManagerDnsEntryFixture(priority: i32) -> networkManagerDnsEntry {
        networkManagerDnsEntry {
            priority,
            interface: None,
            vpn: None,
            servers: Vec::new(),
        }
    }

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

    #[cfg(target_os = "linux")]
    #[test]
    fn networkManagerActiveDnsRejectsInvalidLimitsBeforeBusAccess() {
        for maxConnections in [0, 17] {
            assert_eq!(
                getNetworkManagerActiveDnsConfigurations(maxConnections)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn networkManagerSplitDnsUsesExplicitPriorityForDuplicateDomains() {
        let active = networkManagerActiveDnsSnapshot {
            connections: vec![
                networkManagerConnectionFixture("1", 100, &["~corp.example"]),
                networkManagerConnectionFixture("2", 20, &["corp.example"]),
            ],
            truncated: false,
        };
        let plan = planNetworkManagerDnsCandidates(
            &networkManagerSplitDnsFixture(),
            &active,
            "host.corp.example",
        )
        .unwrap();
        assert_eq!(plan.candidates.len(), 1);
        assert_eq!(plan.candidates[0].connectionIndex, 1);
        assert_eq!(plan.candidates[0].priority, 20);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn networkManagerSplitDnsRetainsCandidatesWhenPriorityIsUnresolved() {
        let active = networkManagerActiveDnsSnapshot {
            connections: vec![
                networkManagerConnectionFixture("1", 0, &["~corp.example"]),
                networkManagerConnectionFixture("2", 20, &["corp.example"]),
            ],
            truncated: false,
        };
        let plan = planNetworkManagerDnsCandidates(
            &networkManagerSplitDnsFixture(),
            &active,
            "host.corp.example",
        )
        .unwrap();
        assert_eq!(plan.candidates.len(), 2);
        assert_eq!(plan.candidates[0].priority, 0);
        assert_eq!(plan.candidates[1].priority, 20);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn networkManagerNegativeParentPriorityShadowsSubdomainOnOtherConnection() {
        let active = networkManagerActiveDnsSnapshot {
            connections: vec![
                networkManagerConnectionFixture("1", -10, &["~corp.example"]),
                networkManagerConnectionFixture("2", -100, &["~api.corp.example"]),
            ],
            truncated: false,
        };
        let plan = planNetworkManagerDnsCandidates(
            &networkManagerSplitDnsFixture(),
            &active,
            "host.api.corp.example",
        )
        .unwrap();
        assert_eq!(plan.candidates.len(), 1);
        assert_eq!(plan.candidates[0].connectionIndex, 0);
        assert_eq!(plan.candidates[0].domain.as_deref(), Some("~corp.example"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn networkManagerDefaultDnsPlanOrdersAndExcludesByPriority() {
        let configuration = networkManagerDnsConfiguration {
            mode: "default".to_owned(),
            rcManager: "symlink".to_owned(),
            entries: vec![
                networkManagerDnsEntryFixture(100),
                networkManagerDnsEntryFixture(-10),
                networkManagerDnsEntryFixture(-5),
            ],
        };
        let plan = planNetworkManagerDefaultDnsEntries(&configuration).unwrap();
        assert!(plan.negativePriorityExclusion);
        assert_eq!(plan.orderedEntryIndices, [1]);
        assert_eq!(plan.excludedEntryIndices, [0, 2]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn networkManagerDefaultDnsPlanKeepsStableTiesAndRejectsSplitDnsModes() {
        let configuration = networkManagerDnsConfiguration {
            mode: "default".to_owned(),
            rcManager: "symlink".to_owned(),
            entries: vec![
                networkManagerDnsEntryFixture(100),
                networkManagerDnsEntryFixture(10),
                networkManagerDnsEntryFixture(10),
            ],
        };
        let plan = planNetworkManagerDefaultDnsEntries(&configuration).unwrap();
        assert!(!plan.negativePriorityExclusion);
        assert_eq!(plan.orderedEntryIndices, [1, 2, 0]);
        assert!(plan.excludedEntryIndices.is_empty());

        let splitDns = networkManagerSplitDnsFixture();
        assert_eq!(
            planNetworkManagerDefaultDnsEntries(&splitDns)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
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

#[cfg(all(test, feature = "systemDns", target_os = "linux"))]
mod systemdRoutePlanChecks {
    use super::*;

    fn server(interfaceIndex: Option<u32>) -> dnsServer {
        dnsServer {
            providerScope: None,
            interfaceIndex,
            address: "192.0.2.53".parse().unwrap(),
            scopeId: None,
            port: None,
            tlsServerName: None,
        }
    }

    fn domain(interfaceIndex: Option<u32>, name: &str) -> dnsDomain {
        dnsDomain {
            providerScope: None,
            interfaceIndex,
            name: name.to_owned(),
            role: dnsDomainRole::routing,
            routeOnly: Some(true),
        }
    }

    fn global(
        domains: Vec<dnsDomain>,
        servers: Vec<dnsServer>,
        fallback: Option<Vec<dnsServer>>,
    ) -> dnsConfiguration {
        dnsConfiguration {
            provider: "systemdResolved",
            servers,
            fallbackServers: fallback,
            domains,
        }
    }

    fn link(interfaceIndex: u32, defaultRoute: bool) -> dnsLinkConfiguration {
        dnsLinkConfiguration {
            interfaceIndex,
            defaultRoute,
            dnsOverTls: None,
            dnssec: None,
            dnssecSupported: None,
            nativeScopesMask: None,
            configuration: dnsConfiguration {
                provider: "systemdResolvedLink",
                servers: vec![server(Some(interfaceIndex))],
                fallbackServers: None,
                domains: Vec::new(),
            },
        }
    }

    #[test]
    fn longestDomainWinsAndKeepsAllBestLinkTies() {
        let configuration = global(
            vec![
                domain(Some(1), "."),
                domain(Some(2), "corp.example.com"),
                domain(Some(3), "corp.example.com"),
            ],
            vec![server(Some(1)), server(Some(2)), server(Some(3))],
            Some(vec![server(None)]),
        );
        let routes = planSystemdResolvedDnsRoutes(
            &configuration,
            &[link(1, true), link(2, true), link(3, false)],
            "host.corp.example.com",
        )
        .unwrap();
        assert_eq!(
            routes
                .iter()
                .map(|route| (route.interfaceIndex, route.matchedLabels))
                .collect::<Vec<_>>(),
            [(Some(2), Some(3)), (Some(3), Some(3))]
        );
    }

    #[test]
    fn noDomainMatchUsesGlobalAndDefaultRouteServers() {
        let configuration = global(
            Vec::new(),
            vec![server(None), server(Some(1)), server(Some(2))],
            Some(vec![server(None)]),
        );
        let routes = planSystemdResolvedDnsRoutes(
            &configuration,
            &[link(1, true), link(2, false)],
            "host.example.net",
        )
        .unwrap();
        assert_eq!(
            routes
                .iter()
                .map(|route| route.interfaceIndex)
                .collect::<Vec<_>>(),
            [None, Some(1)]
        );
        assert!(
            routes
                .iter()
                .all(|route| route.reason == systemdResolvedRouteReason::defaultRoute)
        );
    }

    #[test]
    fn fallbackIsUsedOnlyWhenNoDefaultRouteOrGlobalServerExists() {
        let configuration = global(Vec::new(), Vec::new(), Some(vec![server(None)]));
        let routes =
            planSystemdResolvedDnsRoutes(&configuration, &[link(1, true)], "host.example.net")
                .unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].reason, systemdResolvedRouteReason::fallback);

        let configuration = global(Vec::new(), Vec::new(), None);
        assert!(
            planSystemdResolvedDnsRoutes(&configuration, &[link(1, true)], "host.example.net")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn localNamesRequireAnExplicitLocalRoutingDomain() {
        let configuration = global(vec![domain(Some(1), ".")], vec![server(Some(1))], None);
        assert!(
            planSystemdResolvedDnsRoutes(&configuration, &[link(1, true)], "host.local")
                .unwrap()
                .is_empty()
        );

        let configuration = global(vec![domain(Some(1), "local")], vec![server(Some(1))], None);
        let routes =
            planSystemdResolvedDnsRoutes(&configuration, &[link(1, true)], "host.local").unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].interfaceIndex, Some(1));
    }

    #[test]
    fn invalidOrSingleLabelInputsFailBeforePlanning() {
        let configuration = global(Vec::new(), vec![server(None)], None);
        assert_eq!(
            planSystemdResolvedDnsRoutes(&configuration, &[link(1, true)], "host")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            planSystemdResolvedDnsRoutes(
                &configuration,
                &[link(1, true), link(1, false)],
                "host.example.net"
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidData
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

/// Why systemd-resolved includes a scope in a unicast DNS route plan.
#[cfg(all(feature = "systemDns", target_os = "linux"))]
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum systemdResolvedRouteReason {
    matchedDomain,
    defaultRoute,
    fallback,
}

/// A DNS scope that systemd-resolved's documented routing rules may query.
#[cfg(all(feature = "systemDns", target_os = "linux"))]
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct systemdResolvedRouteCandidate {
    /// None is the global systemd-resolved scope; Some(index) is one interface link.
    pub interfaceIndex: Option<u32>,
    pub reason: systemdResolvedRouteReason,
    /// Set only when a search/routing domain matched; equal best matches are all retained.
    pub matchedLabels: Option<usize>,
}

/// One configured search suffix and the DNS scopes matching its expanded name.
#[cfg(all(feature = "systemDns", target_os = "linux"))]
#[allow(non_camel_case_types)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct systemdResolvedSearchCandidate {
    /// None is the global configuration; Some(index) is a per-link search domain.
    pub interfaceIndex: Option<u32>,
    pub searchDomainIndex: usize,
    pub searchDomain: String,
    pub expandedName: String,
    pub routes: Vec<systemdResolvedRouteCandidate>,
}

/// Search suffix candidates in snapshot order; `truncated` reports omitted suffixes.
#[cfg(all(feature = "systemDns", target_os = "linux"))]
#[allow(non_camel_case_types)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct systemdResolvedSearchPlan {
    pub candidates: Vec<systemdResolvedSearchCandidate>,
    pub truncated: bool,
}

/// Plans candidate unicast DNS scopes for a multi-label name from systemd-resolved snapshots.
///
/// Best matching search/routing domains win by label count, preserving all ties. With no
/// usable matching domain, global servers and links marked DefaultRoute are candidates;
/// reported fallback servers are used only when neither is available. This is a snapshot-based
/// plan, not a query or a guarantee of the resolver's eventual answer. Supply all current links.
#[cfg(all(feature = "systemDns", target_os = "linux"))]
pub fn planSystemdResolvedDnsRoutes(
    globalConfiguration: &dnsConfiguration,
    links: &[dnsLinkConfiguration],
    queryName: &str,
) -> io::Result<Vec<systemdResolvedRouteCandidate>> {
    let serverScopes = validateSystemdResolvedSnapshots(globalConfiguration, links)?;
    let queryName = validateDnsName(queryName)?.to_ascii_lowercase();
    if !queryName.is_empty() && !queryName.contains('.') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Systemd DNS route planning requires a multi-label name",
        ));
    }
    let localName = queryName == "local" || queryName.ends_with(".local");
    let mut domainMatches = Vec::new();
    for matched in globalConfiguration.matchDomainSuffixes(&queryName)? {
        let domain = &globalConfiguration.domains[matched.domainIndex];
        if !matches!(domain.role, dnsDomainRole::search | dnsDomainRole::routing) {
            continue;
        }
        if localName {
            let suffix = validateDnsName(&domain.name)?.to_ascii_lowercase();
            if suffix.is_empty() || !(suffix == "local" || suffix.ends_with(".local")) {
                continue;
            }
        }
        if serverScopes.contains(&domain.interfaceIndex) {
            domainMatches.push((domain.interfaceIndex, matched.matchedLabels));
        }
    }
    if let Some(bestLabels) = domainMatches.iter().map(|(_, labels)| *labels).max() {
        let mut candidates = Vec::new();
        for (interfaceIndex, matchedLabels) in domainMatches {
            if matchedLabels == bestLabels
                && !candidates
                    .iter()
                    .any(|candidate: &systemdResolvedRouteCandidate| {
                        candidate.interfaceIndex == interfaceIndex
                    })
            {
                candidates.push(systemdResolvedRouteCandidate {
                    interfaceIndex,
                    reason: systemdResolvedRouteReason::matchedDomain,
                    matchedLabels: Some(matchedLabels),
                });
            }
        }
        return Ok(candidates);
    }
    if localName {
        return Ok(Vec::new());
    }

    let mut candidates = Vec::new();
    if serverScopes.contains(&None) {
        candidates.push(systemdResolvedRouteCandidate {
            interfaceIndex: None,
            reason: systemdResolvedRouteReason::defaultRoute,
            matchedLabels: None,
        });
    }
    for link in links {
        if link.defaultRoute && serverScopes.contains(&Some(link.interfaceIndex)) {
            candidates.push(systemdResolvedRouteCandidate {
                interfaceIndex: Some(link.interfaceIndex),
                reason: systemdResolvedRouteReason::defaultRoute,
                matchedLabels: None,
            });
        }
    }
    if !candidates.is_empty() {
        return Ok(candidates);
    }
    if globalConfiguration
        .fallbackServers
        .as_ref()
        .is_some_and(|servers| !servers.is_empty())
    {
        return Ok(vec![systemdResolvedRouteCandidate {
            interfaceIndex: None,
            reason: systemdResolvedRouteReason::fallback,
            matchedLabels: None,
        }]);
    }
    Ok(Vec::new())
}

#[cfg(all(feature = "systemDns", target_os = "linux"))]
fn validateSystemdResolvedSnapshots(
    globalConfiguration: &dnsConfiguration,
    links: &[dnsLinkConfiguration],
) -> io::Result<std::collections::HashSet<Option<u32>>> {
    if globalConfiguration.provider != "systemdResolved"
        || links.len() > 256
        || globalConfiguration.domains.len() > 16384
        || globalConfiguration.servers.len() > 16384
        || globalConfiguration
            .fallbackServers
            .as_ref()
            .is_some_and(|servers| servers.len() > 16384)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected bounded systemd-resolved DNS snapshots",
        ));
    }
    let mut linkIndices = Vec::with_capacity(links.len());
    let mut linkRowCount = 0usize;
    for link in links {
        linkRowCount = linkRowCount
            .checked_add(link.configuration.servers.len())
            .and_then(|count| count.checked_add(link.configuration.domains.len()))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "DNS link row count overflow")
            })?;
        if link.interfaceIndex == 0
            || link.configuration.provider != "systemdResolvedLink"
            || link.configuration.servers.len() > 16384
            || link.configuration.domains.len() > 16384
            || linkIndices.contains(&link.interfaceIndex)
            || link
                .configuration
                .servers
                .iter()
                .any(|server| server.interfaceIndex != Some(link.interfaceIndex))
            || link
                .configuration
                .domains
                .iter()
                .any(|domain| domain.interfaceIndex != Some(link.interfaceIndex))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Inconsistent systemd-resolved link snapshot",
            ));
        }
        linkIndices.push(link.interfaceIndex);
    }
    if linkRowCount > 65536 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "DNS link snapshots exceed the row limit",
        ));
    }
    Ok(globalConfiguration
        .servers
        .iter()
        .map(|server| server.interfaceIndex)
        .collect())
}

/// Expands a single-label hostname through configured search domains, then plans DNS scopes for
/// each resulting multi-label name. The D-Bus snapshots do not expose `ResolveUnicastSingleLabel`,
/// so an empty result does not prove that direct single-label forwarding is disabled.
/// Multi-label inputs are rejected; systemd-resolved does not apply search suffixes to them.
#[cfg(all(feature = "systemDns", target_os = "linux"))]
pub fn planSystemdResolvedSingleLabelSearches(
    globalConfiguration: &dnsConfiguration,
    links: &[dnsLinkConfiguration],
    queryLabel: &str,
) -> io::Result<systemdResolvedSearchPlan> {
    validateSystemdResolvedSnapshots(globalConfiguration, links)?;
    if queryLabel.contains('.') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Systemd DNS search expansion requires a single-label name",
        ));
    }
    let queryLabel = validateDnsName(queryLabel)?.to_ascii_lowercase();
    if queryLabel.is_empty() || queryLabel.contains('.') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Systemd DNS search expansion requires a single-label name",
        ));
    }
    let mut candidates = Vec::new();
    let mut truncated = false;
    for (searchDomainIndex, domain) in globalConfiguration.domains.iter().enumerate() {
        if domain.role != dnsDomainRole::search || domain.routeOnly == Some(true) {
            continue;
        }
        let suffix = validateDnsName(&domain.name)?;
        if suffix.is_empty() {
            continue;
        }
        if candidates.len() == 256 {
            truncated = true;
            break;
        }
        let expandedName = format!("{queryLabel}.{}", suffix.to_ascii_lowercase());
        let routes = planSystemdResolvedDnsRoutes(globalConfiguration, links, &expandedName)?;
        candidates.push(systemdResolvedSearchCandidate {
            interfaceIndex: domain.interfaceIndex,
            searchDomainIndex,
            searchDomain: domain.name.clone(),
            expandedName,
            routes,
        });
    }
    Ok(systemdResolvedSearchPlan {
        candidates,
        truncated,
    })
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

#[cfg(all(test, feature = "systemDns"))]
mod macosScopeChecks {
    use super::*;
    #[test]
    fn runtimeLongestMatchExcludesStoredAndBroaderScopes() {
        let scopes = [
            "State:/Network/Service/broad/DNS",
            "State:/Network/Service/specific/DNS",
            "Setup:/Network/Service/stored/DNS",
        ];
        let configuration = dnsConfiguration {
            provider: "macosDynamicStore",
            servers: scopes
                .iter()
                .map(|scope| dnsServer {
                    providerScope: Some((*scope).into()),
                    interfaceIndex: None,
                    address: "192.0.2.1".parse().unwrap(),
                    scopeId: None,
                    port: None,
                    tlsServerName: None,
                })
                .collect(),
            fallbackServers: None,
            domains: scopes
                .iter()
                .zip(["example", "corp.example", "host.corp.example"])
                .map(|(scope, name)| dnsDomain {
                    providerScope: Some((*scope).into()),
                    interfaceIndex: None,
                    name: name.into(),
                    role: dnsDomainRole::supplementalMatch,
                    routeOnly: None,
                })
                .collect(),
        };
        let plan = planMacosDnsScopes(
            &configuration,
            "host.corp.example",
            &["broad".into(), "specific".into()],
        )
        .unwrap();
        assert_eq!(plan.serverIndices, [1]);
        assert!(plan.supplementalMatch);
        assert!(
            planMacosDnsScopes(&configuration, "elsewhere.test", &[])
                .unwrap()
                .serverIndices
                .is_empty()
        );
    }
}
