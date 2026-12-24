# DNS and name resolution

[Usage index](../usage.md)

## On this page

- [Resolve a host name or IP literal](#resolve-a-host-name-or-ip-literal)
- [Query explicit DNS records](#query-explicit-dns-records)
- [Encrypted DNS](#encrypted-dns)
- [Read configured DNS](#read-configured-dns)
- [Per-link DNS security observations](#per-link-dns-security-observations)

## Resolve a host name or IP literal

`unifinet::system::dns::resolveHost(host, port)` returns `std::io::Result<Vec<std::net::SocketAddr>>` using the standard library's OS resolver. It preserves returned address order, duplicate entries and native errors. Empty and NUL-containing input is rejected before resolution. This API is available without an optional dependency.

```rust
let addresses = unifinet::system::dns::resolveHost("127.0.0.1", 443)?;
```

Numeric loopback examples/tests do not require an external DNS service or start a connection:

```sh
cargo run --example resolve --offline
```

Host names may consult OS-configured name services and generate DNS traffic. This is blocking system resolution, with no portable timeout or cancellation; avoid calling it on a GUI thread. It does not configure DNS, expose split-DNS settings, perform arbitrary DNS record queries or implement DNSSEC/DoH/DoT. Results do not prove reachability, ownership or application activity.

## Query explicit DNS records

Enable the optional `dns` feature for `protocols::dns`. It uses Hickory's typed record/query APIs; this is separate from `system::dns::resolveHost`, OS-configured resolution and DNS settings. Supply a `ResolverConfig` containing explicit server IPs and connection protocols to `createResolver(config, timeout)`.

Run it within a Tokio runtime. No OS resolver/search configuration is loaded and the hosts file is bypassed.

`queryRecords(&resolver, absoluteName, recordType, timeout).await` supports Hickory record types such as A, AAAA, MX, TXT, NS, SOA, SRV and PTR. Names must be parsed `Name` values ending in a dot. Zero or unrepresentable timeouts fail before querying. The wrapper applies a whole-lookup deadline, including CNAME chasing.

Native `Lookup` results preserve typed answers, TTL/expiry and message sections; NXDOMAIN and transport failures remain native errors. Dropping the future stops waiting, but cannot recall sent packets or promise immediate termination of shared resolver background work.

The helper disables resolver-level retries and uses case randomization and a cache bounded to 128 responses. Configure both UDP and TCP when truncation fallback is needed. Responses may come from this resolver's cache. Plain DNS does not provide transport confidentiality or DNSSEC validation; a response's AD flag is not proof of local validation.

Record results alone do not establish whether an application contacted that destination.

The `dns` example requires an explicit numeric server address, absolute name and record type; with no arguments it exits without querying anything. The local test suite verifies typed A/AAAA/MX/TXT records, negative responses, wrong-ID rejection, UDP truncation fallback to TCP and deadline handling.

Other record types use the same native API but have not each received a separate integration fixture.

## Encrypted DNS

Enable `dnsTls` for DNS-over-TLS, `dnsHttps` for DNS-over-HTTPS or `dnsQuic` for DNS-over-QUIC (the latter two also enable DNS TLS support). These use the DNS module above, with certificate/hostname validation and platform trust defaults. Configure native `NameServerConfig::tls(ip, serverName)` or `NameServerConfig::https(ip, serverName, path)` or `NameServerConfig::quic(ip, serverName)` entries and pass the resulting `ResolverConfig` to `createResolver`.

The server IP is explicit, avoiding a hidden bootstrap DNS query; the separate server name is used for TLS identity verification. The native connection configuration supports nonstandard ports.

Configure only encrypted connections when plaintext fallback is unacceptable. Enabling a feature does not rewrite an application's resolver configuration or OS DNS settings. Resolver errors do not trigger a library-added plaintext fallback.

Use `resolverBuilder(config, timeout)?.with_tls_config(clientConfig).build()?` when an application needs a private CA or mutual TLS. This exposes the same bounded defaults before the native build step.

Callers overriding native options own the resulting policy. Keep certificate and name verification enabled; test fixtures install no global CA.

## Read configured DNS

Enable `systemDns` and call `system::dns::getDnsConfiguration()` from a worker thread. This is a read-only provider snapshot, separate from host resolution and explicit-server record queries. It does not resolve names, activate a resolver service or change settings.

The Linux backend uses an already-running systemd-resolved on the system bus. It pins the current unique bus owner, then reads its DNSEx, FallbackDNSEx and Domains properties. Each server retains interface scope, IPv4/IPv6 address, reported port and optional TLS server name. Domains retain search versus routing-only evidence and provider order.

A zero native port remains Some(0), meaning the provider's automatic/default port; it is not a ready-to-connect socket address.

Unavailable services, missing supported properties and invalid provider data return errors. Native bus errors remain available through the I/O error source. Fallback servers distinguish not reported (None) from explicitly empty (Some(empty)). The current backend reports its provider as systemdResolved.

The Windows backend below reports a separate adapter view. The macOS backend below supplies a public Dynamic Store view. Other OSes return Unsupported.

On Linux systems without systemd-resolved, `system::dns::readResolvConfConfiguration()` reads `/etc/resolv.conf` as a separate `linuxResolvConf` file view. It extracts ordered numeric nameservers and the final `search` or legacy `domain` list, with a 64 KiB file cap and strict recognized-line validation.

Unknown directives such as `options` are not decoded. This does not follow the file into the active resolver's upstream state: for example, a systemd stub file may expose only `127.0.0.53`. The function is explicit and is not used as a silent fallback by `getDnsConfiguration()`. The recognized directive behavior follows [resolv.conf(5)](https://man7.org/linux/man-pages/man5/resolv.conf.5.html).
Run `cargo run --locked --offline --features systemDns --example resolv-conf` on Linux to print provider and record counts only.

This view does not include per-link default-route, DNSSEC or DNS-over-TLS mode settings, browser-specific DNS or application overrides. It cannot predict every split-DNS decision or establish that traffic was encrypted. Interface indices are transient and scope link-local IPv6 servers. The operation uses three-second bus-method timeouts, not a whole-operation deadline for connection setup and all requests.

On Linux with NetworkManager, `system::dns::getNetworkManagerDnsConfiguration()` reads the DNS manager's current `Mode`, `RcManager` and `Configuration` properties from the already-running system service. Each entry retains ordered numeric servers, native relative priority, optional interface name and optional VPN flag.

Lower priority values have higher native priority. The NetworkManager property does not report routing domains, so this view cannot plan split DNS or establish the resolver's effective upstream. It is a separate provider view and does not silently override the systemd-resolved or `resolv.conf` APIs.

Run `cargo run --locked --offline --features systemDns --example networkmanager-dns` for counts and mode only; it does not print server addresses or domain values. See the [NetworkManager DNS manager API](https://networkmanager.dev/docs/api/latest/gdbus-org.freedesktop.NetworkManager.DnsManager.html).

When the manager reports `Mode=default`, `planNetworkManagerDefaultDnsEntries(configuration)` returns aggregate entry indices ordered by priority and identifies entries excluded by a negative priority. Equal priorities preserve snapshot order. It models the manager's priority rule, not which server a resolver contacts first or whether it falls back. Split-DNS modes use the active per-connection candidate planner below.

`system::dns::getNetworkManagerActiveDnsConfigurations(maxConnections)` separately reads up to 16 active connection objects and their activated IPv4/IPv6 DNS configurations. It preserves transient active-connection/device object paths, VPN status, IPv4/IPv6 default-route ownership, native `DnsPriority`, `Domains`, and `Searches`; routing-only values such as `~.` remain unmodified.

The default-route flags are evidence only: they do not include route metrics and do not identify which aggregate DNS-manager server entry belongs to a connection. The active path list is checked before and after collection, but DNS properties can change while the objects are read, so this remains a non-atomic view.

Each D-Bus call has a 500 ms timeout. Profile-level `DnsPriority` can remain zero while the DNS manager's aggregate priority is normalized; these APIs keep the two native views separate. NetworkManager uses per-connection search domains and DNS priorities for split routing when the configured plugin supports it, but global DNS settings and resolver plugin mode also affect effective behavior.

See the [active connection API](https://networkmanager.dev/docs/api/latest/gdbus-org.freedesktop.NetworkManager.Connection.Active.html), [IPv4 config API](https://networkmanager.dev/docs/api/latest/gdbus-org.freedesktop.NetworkManager.IP4Config.html), and [DNS priority/search semantics](https://networkmanager.dev/docs/api/latest/settings-ipv4.html).

`planNetworkManagerDnsCandidates(configuration, active, queryName)` ranks matching active-connection suffix evidence. In documented split-DNS modes, it applies NetworkManager priority rules among duplicate domains within an address family: the lowest explicit priority wins, and a negative-priority parent may shadow a subdomain configured on another connection.

A priority of zero uses a global/provider default that this snapshot cannot resolve, so matching candidates are retained. It reports active default-route DNS connections as fallback only when no configured suffix matches. It identifies split-DNS support for `dnsmasq` and `systemd-resolved`; `default` and `none` are marked unsupported, and other modes unknown.

This does not associate aggregate DnsManager servers with connections, apply global DNS overrides, break default-route ties by route metric, expand single-label search queries, or predict the actual resolver/server. See the [NetworkManager DNS priority and split-DNS rules](https://networkmanager.dev/docs/api/latest/settings-ipv4.html#property-ipv4.dns-priority).

For a counts-only sample, pass an explicit query name: `cargo run --locked --offline --features systemDns --example networkmanager-dns -- corp.example`.

`cargo run --features systemDns --example system-dns --offline` prints provider and counts without logging server addresses or domains. The current Linux host check succeeded; Windows/macOS runtime checks remain pending.

On Windows, the same operation reads IP Helper GetAdaptersAddresses. It returns adapter-configured DNS servers and adapter DNS suffixes. Servers retain family-specific interface index, explicit IPv6 socket scopeId and reported port. providerScope retains the native adapter identifier so IPv4/IPv6 rows with differing indices can be grouped with the adapter's suffix.

Domain interfaceIndex is the adapter's IPv4 index, or IPv6 index when IPv4 is absent; providerScope preserves their shared association. A missing interface index is unreported, not evidence of a global rule.

Windows does not report fallback servers, routing-only semantics or TLS identity through this call: their fields remain None. An adapter suffix is not a complete global DNS search-order or NRPT policy. Inactive adapter configuration can be included. This snapshot does not include Windows encrypted-DNS policy, application overrides or another process's network compartment.

Native buffers/retries/traversals are bounded, with malformed data failing instead of producing a partial success. Windows code and fixtures have been cross-compiled; native execution remains pending.

On macOS, the operation uses public SystemConfiguration Dynamic Store APIs. It reads State:/Network and Setup:/Network global/service DNS dictionaries in one copy request, retaining each native key as providerScope. Runtime and persistent records stay separate; they may contain overlapping or inactive configuration.

Lexicographic record order is not resolver priority. Within each dictionary, server/domain order is preserved.

The backend returns configured numeric server addresses, optional ServerPort, interface context when available and numeric/named IPv6 zones. Domains retain their native role: defaultDomain, search or supplementalMatch. The shared role field also distinguishes Linux routing/search and Windows adapterSuffix entries.

Supplemental match domains are not automatically labelled routing-only: public data alone does not prove that. Wildcard interface contexts remain unscoped. Unknown fallback/TLS metadata remains None.

This public view omits aggregate private resolver state, resolver/service priorities, multicast/private resolver configuration, encrypted-DNS profiles and application overrides. It is not an implementation of scutil --dns or a prediction of all split-DNS decisions. Framework failures carry dnsProviderError with a native SystemConfiguration code, rather than treating those codes as Unix errno. This blocking provider has no added whole-operation cancellation/deadline.

With `systemDns`, `dnsConfiguration::matchDomainSuffixes(queryName)` returns configured suffix matches ordered by label specificity and retains each original domain index/role. It validates DNS label lengths, handles ASCII case-insensitively and requires label boundaries. The root domain `.` matches every valid name with zero matched labels, so it appears after specific suffixes as catch-all evidence.

This is only a string match over one provider snapshot: it does not select servers or reconcile interface/provider precedence, search behavior, inactive records, or OS-specific resolver policy. `matchDnsDomainSuffixes(&[&configA, &configB], queryName)` ranks matches across up to 256 snapshots and preserves equal-specificity ties with provider/configuration indices; it never chooses a winning resolver.

On Linux, `system::dns::planSystemdResolvedDnsRoutes(global, links, queryName)` applies systemd-resolved's documented unicast routing rules to a multi-label name: it returns all scopes with the most-specific matching search/routing domain, otherwise global and `DefaultRoute` scopes, otherwise reported fallback DNS.

It requires the global snapshot plus the current link snapshots; collection is not atomic, so the plan can be stale if network state changes between reads. It does not query DNS, select one server within a scope, model local synthetic records or link-local reverse lookup, or predict the final response.

Names ending in `.local` are only planned when an explicit matching `.local` domain is configured.

`planSystemdResolvedSingleLabelSearches(global, links, queryLabel)` returns bounded expanded-name and route candidates for configured systemd-resolved search domains. It only handles single-label names and preserves snapshot order; an empty result does not establish whether direct single-label forwarding is enabled because `ResolveUnicastSingleLabel` is not exposed by these snapshots.

The planner does not issue lookups or predict which search suffix returns an answer. The `systemd-dns-plan` example accepts either a multi-label query name or a single label and prints candidate counts. See [systemd-resolved routing and single-label behavior](https://www.freedesktop.org/software/systemd/man/latest/systemd-resolved.html), [resolved.conf search domains](https://www.freedesktop.org/software/systemd/man/latest/resolved.conf.html), and the [resolve1 API](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.resolve1.html).
Run `cargo run --locked --offline --features systemDns --example systemd-dns-plan -- host.example.com` on Linux to print candidate scope IDs and reasons only. It reads current systemd-resolved state; it does not send DNS queries or change settings.

## DNS over QUIC

Enable `dnsQuic` and configure `protocols::dns::config::NameServerConfig::quic(numericIp, serverName)` through the existing `resolverBuilder`/`createResolver` API. The native default port is 853; connection configuration can explicitly override it. `queryRecords` retains its absolute-name check, whole-lookup deadline and typed errors/results, while the factory retains its bounded 128-response cache and explicit-server/hosts-file policy.

No second resolver or application-created QUIC endpoint is needed. Enabling this transport does not activate the separate generic `quic` module, rewrite OS DNS or add a plaintext fallback. Choose only the connection protocols you intend to permit.

Hickory handles dedicated QUIC streams, `doq` ALPN and DNS framing. Private IPv4 loopback fixtures verify a typed record response, zero query IDs, rejection of nonzero response IDs, untrusted issuer/wrong-name failure and mismatched ALPN failure. Existing DNS-over-TLS and DNS-over-HTTPS use the same resolver interfaces.

Native Windows/macOS execution, IPv6 DoQ, transport-specific cancellation/draining, loss/migration/resource pressure and client-certificate exchanges remain pending; query timeout stops waiting rather than recalling packets or guaranteeing immediate driver shutdown.

Logging belongs to the consuming app: unifinet installs no subscriber/logger and writes no DNS logs. The pinned native Hickory QUIC stream implementation includes debug events containing serialized DNS bytes. Production global logging must disable DEBUG/TRACE for payload-level targets such as `hickory_net::quic::quic_stream` (INFO or stricter), rather than assuming transport encryption also protects diagnostic output. No global logging or compiler policy is changed by this feature.

## Async OS hostname resolution

With `transportAsync`, `system::dns::resolveHostAsync(host, port, timeout, maxAddresses)` returns `hostResolution { addresses, truncated }`. It uses the OS resolver through the caller's Tokio runtime, preserves native address order and duplicates, and does not connect to returned endpoints.

Host input is limited to 255 bytes without NUL; output accepts1..=16384 addresses. Port zero remains valid native address data. This is separate from explicit-server DNS/DoH/DoT clients and configured DNS inventory.

The positive cooperative deadline bounds waiting and rejects late completion. An OS lookup running on Tokio's blocking pool may continue after timeout/cancellation; no hard native cancellation or total memory bound is promised. The resolver may allocate its full result before a bounded prefix is returned.

Avoid spawning unbounded simultaneous lookups, and apply a separate deadline to subsequent connections. Native resolver failures retain their I/O errors; configured name services may perform network requests. The existing blocking `resolveHost` remains unchanged.

## Read systemd-resolved link configuration

With `systemDns`, `system::dns::getDnsLinkConfiguration(interfaceIndex)` reads an existing systemd-resolved Link on Linux. It returns that interface's DNS servers, search/routing domains and DNS `defaultRoute` flag. The flag concerns DNS routing, not the IP default route. This blocking read pins the existing service owner, uses three-second per-call deadlines and does not activate a service or change settings.

A disappearing interface or unavailable provider returns an error; other platforms currently return `Unsupported`. The snapshot does not predict every application's resolver choice, resolve provider precedence, or provide an atomic view across interface changes. Link fallback servers are unreported (`None`).

## Per-link DNS security observations

systemDns getDnsLinkConfiguration also returns optional dnsOverTls and dnssec provider strings, dnssecSupported and nativeScopesMask. Missing properties remain None; explicit false and zero stay distinct from missing. Unknown future mode strings/bits are retained, with bounded strings and strict native types.

These fields are read from the existing pinned resolved Link properties; no resolver activation, DNS query or configuration write is added.

The mode strings describe provider configuration. dnssecSupported is the native capability observation, not validation evidence for any answer; nativeScopesMask describes active resolver scopes rather than forwarding or full provider precedence. See the [resolved Link API](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.resolve1.html) for the provider meanings.

Callers can obtain link indices from interface inventory and request explicit links; resolved does not document a link-list method. These added dnsLinkConfiguration fields require downstream struct literals to be updated.

## Read macOS DNS service order

With `systemDns`, `getMacosDnsServiceOrder()` reads the current network location’s user-specified service identifiers in order. It returns `None` when no current set/order is available, and Unsupported on other OSes. Match identifiers to the service component in Dynamic Store provider scopes.

This stored preference is separate from runtime DNS resolver precedence; supplemental/scoped resolvers and active state can differ. Reads are sequential and do not form an atomic DNS snapshot. Apple documents the order in [SCNetworkSetGetServiceOrder](https://developer.apple.com/documentation/systemconfiguration/scnetworksetgetserviceorder(_:)).

## Plan macOS DNS scopes

`planMacosDnsScopes(&configuration, queryName, serviceOrder)` returns indices of runtime State DNS servers from the longest matching supplemental scopes. With no supplemental match it retains runtime scopes without supplemental domains. Setup records are excluded. Service order sorts eligible candidates as preference evidence; native search_order, interface scoping and reachability are not modeled.

The planner rejects foreign providers and excessive inputs. It does not issue DNS queries.
