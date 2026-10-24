# Use unifinet

`unifinet` is the working name for a reusable Rust networking foundation. Its first version contains Aura's existing bounded observation accounting engine. It has no Aura, GUI, SQLite, D-Bus or OS-service dependency. It does not install services. Packet capture and transient firewall operations require explicit optional features and calls.

From another Rust application, add a path dependency pointing to the `unifinet` directory:

```toml
[dependencies]
unifinet = { path = "/path/to/unifinet" }
```

Run the self-checking synthetic example from this project's root:

```sh
cargo run --example usage --offline
cargo test --offline
```

The example feeds two cumulative counter samples into `observationCore`, which produces a 20-byte sent delta and a 40-byte received delta. Those values are synthetic, not device traffic.

## Current API

- `measurementContext`: supplies the byte measurement basis and native process-time basis.
- `counterSample`: one cumulative counter sample with counter identity and ownership evidence.
- `observationCore::new`: creates an isolated collector session.
- `ingest`: validates sample progression and produces a usage delta when consecutive evidence exists.
- `completeSample`: records native collector loss diagnostics.
- `getStatus`, `listProcesses`, `queryUsage`, `snapshot`: read the bounded current window.
- `stop`: marks stopped or failed collection.

The first sample and counter resets establish baselines and produce no measured usage. Conflicting duplicates and ownership changes without shared evidence are rejected. Gaps remain visible; absent evidence is not converted into zero traffic. The engine keeps up to 16,384 counters/processes and 4,096 observations; older observations are evicted and reported as partial retention.

The current interface preserves the existing v0 names and JSON-shaped outputs for compatibility. `socketCookie` means the adapter's counter-instance identity within its session; the first implemented input path uses Linux socket cookies. `processStartedNs` must be interpreted using `processTimeBasis`; it is not a universal wall-clock timestamp. `observed` ownership means evidence supplied by the adapter, not a guarantee of exclusive ownership. Adapters remain responsible for native evidence and input-schema validation. The broader cross-platform contract is not yet stable.

## What is available

Aura's existing Linux adapter consumes its experimental collector stream and now uses this engine through compatibility exports. It remains in `platform/linux`; it is not a reusable Windows/macOS backend inside this package.

Native Windows and macOS traffic collectors, enforcement, typed cross-platform connection events and portable service packaging are not implemented by this crate yet. Their APIs require platform-specific permissions and, in some cases, signed native components. Compiling this engine on an OS does not verify those capabilities there.

No third-party project implementation was copied into this package. It is not published; release licensing and a stable external API remain undecided.

## Read local interface addresses

This optional feature uses if-addrs, which calls getifaddrs on POSIX and GetAdaptersAddresses on Windows. Dependency support is not runtime verification on every OS. Other OSes return `std::io::ErrorKind::Unsupported` from this module; they do not silently return an empty snapshot.

```toml
[dependencies]
unifinet = { path = "/path/to/unifinet", features = ["interfaces"] }
```

Call `unifinet::system::interfaces::listInterfaceAddresses()` to obtain one record per IP address, with interface name/index, address, subnet mask, optional consistent CIDR prefix, reported broadcast address, loopback/point-to-point flags and backend link-state evidence. The function is read-only, needs no Aura daemon and makes no outgoing network request. Errors retain their native `std::io::Error` information.

```sh
cargo run --features interfaces --example interfaces --offline
cargo test --features interfaces --offline
```

This is not a complete inventory of interfaces without addresses, gateways, DNS servers, MAC addresses or routing tables. Indices are transient. IPv6 scope IDs are not exposed. POSIX RUNNING flags and Windows operational states are distinguished by `stateBasis`; neither establishes internet reachability. The native example prints only record counts to avoid exposing local addresses in logs.

The interfaces dependency is optional: interface enumeration is disabled unless the interfaces feature is selected. Accounting and standard-library system name resolution remain available by default.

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

## TCP and UDP

`protocols::tcp::connectTcp(address, timeout)` opens a numeric TCP destination and sets per-operation read/write deadlines. `protocols::udp::bindUdp(address, timeout)` binds a local UDP socket with the same deadline policy. Both reject zero timeouts and preserve `std::io::Error`. They return standard Rust sockets, so standard read/write, shutdown, local/peer address and datagram operations remain available without duplicate APIs.

Timeouts apply to individual operations, not an entire conversation. Neither function resolves host names; keep blocking name lookup separate. UDP `connect` selects a peer/filter; it does not prove reachability or establish a reliable session. Callers choose bind addresses explicitly; binding a public address may expose a listener. TCP listener creation remains the standard `TcpListener::bind` API.

## HTTP and WebSocket

Enable only the integrations your application needs:

```toml
unifinet = { path = "/path/to/unifinet", features = ["http", "websocket"] }
```

`protocols::http` exposes reqwest's native APIs and errors. `createClient(timeout)` creates a reusable async HTTP/HTTPS client; the caller supplies a Tokio runtime. `createBlockingClient(timeout)` serves blocking worker threads. Both set request/connect deadlines and retain TLS certificate validation and system proxy defaults. Use the exposed native builder for custom roots, redirect/proxy policy or other options. HTTP error status codes require `error_for_status` when they should fail the operation. Responses are streamed; callers must limit downloaded body size rather than collecting arbitrary bodies into memory. Never disable TLS validation to work around a certificate error.

`protocols::websocket` exposes tungstenite's native handshake, client, server and message APIs, including TLS for wss URLs. Pass `boundedConfig()` to config-aware APIs to limit messages to 4 MiB, frames to 1 MiB and the write buffer to 4 MiB. The limits are not automatically applied when calling upstream default constructors. Set I/O deadlines on the underlying stream; the convenience hostname connection path does not provide an overall DNS/connect/handshake deadline. An upgraded socket alone does not implement application authentication, reconnect logic or message schemas. Native blocking WSS convenience constructors also require a configured Rustls crypto provider; this library does not install a process-global provider. Use the explicit-config `openSecureClient` helper below rather than assuming native-root support alone initializes cryptography.

Dependency API names remain unchanged. Project-owned helpers use camelCase. Standalone TLS, QUIC and HTTP/3 APIs require their separate features. Optional `websocketAsync` adds caller-stream async handshakes described below. No protocol client runs at library startup.

Run local protocol checks with `cargo test --all-features --offline`. They use loopback servers and a test-only CA to check HTTP exchange/timeouts, HTTPS trust acceptance/rejection, TCP/UDP I/O and WebSocket message limits. They do not install certificates or contact public services.

## Link metadata and route summaries

Enable the optional `inventory` feature for `system::inventory::listInterfaceLinks()` and `listRouteSummaries()`. Native getifs calls supply link name/index, local MTU and optional MAC address, including links without assigned IP addresses. Route rows include interface index, destination/prefix, optional gateway and a default-route flag. Both operations preserve native I/O errors and perform no outbound probe or network configuration change. Other OSes outside Linux/Windows/macOS return Unsupported.

```sh
cargo run --features inventory --example inventory --offline
```

The example prints counts only. Returned addresses/MACs are sensitive; callers decide whether to retain or display them. Snapshots can race with interface changes and indices are not stable identities.

These are simplified routes. They omit metrics, table IDs and policy rules. Linux custom policy tables, source/TOS constraints, rejecting routes and cross-family gateways are excluded; multipath rows lose weights. macOS omits non-UP routes, with link-layer gateways having no IP value. Windows treats a missing family table as empty. A default-route row does not identify the kernel's actual choice for a particular destination, VPN or policy. IPv6 gateway link scope requires the supplied interface index. Full policy routing, neighbors and configured DNS remain separate work. The earlier `interfaces` feature and API remain compatible.

## Query explicit DNS records

Enable the optional `dns` feature for `protocols::dns`. It uses Hickory's typed record/query APIs; this is separate from `system::dns::resolveHost`, OS-configured resolution and DNS settings. Supply a `ResolverConfig` containing explicit server IPs and connection protocols to `createResolver(config, timeout)`. Run it within a Tokio runtime. No OS resolver/search configuration is loaded and the hosts file is bypassed.

`queryRecords(&resolver, absoluteName, recordType, timeout).await` supports Hickory record types such as A, AAAA, MX, TXT, NS, SOA, SRV and PTR. Names must be parsed `Name` values ending in a dot. Zero or unrepresentable timeouts fail before querying. The wrapper applies a whole-lookup deadline, including CNAME chasing. Native `Lookup` results preserve typed answers, TTL/expiry and message sections; NXDOMAIN and transport failures remain native errors. Dropping the future stops waiting, but cannot recall sent packets or promise immediate termination of shared resolver background work.

The helper disables resolver-level retries and uses case randomization and a cache bounded to 128 responses. Configure both UDP and TCP when truncation fallback is needed. Responses may come from this resolver's cache. Plain DNS does not provide transport confidentiality or DNSSEC validation; a response's AD flag is not proof of local validation. Record results alone do not establish whether an application contacted that destination.

The `dns` example requires an explicit numeric server address, absolute name and record type; with no arguments it exits without querying anything. The local test suite verifies typed A/AAAA/MX/TXT records, negative responses, wrong-ID rejection, UDP truncation fallback to TCP and deadline handling. Other record types use the same native API but have not each received a separate integration fixture.

## Encrypted DNS

Enable `dnsTls` for DNS-over-TLS, `dnsHttps` for DNS-over-HTTPS or `dnsQuic` for DNS-over-QUIC (the latter two also enable DNS TLS support). These use the DNS module above, with certificate/hostname validation and platform trust defaults. Configure native `NameServerConfig::tls(ip, serverName)` or `NameServerConfig::https(ip, serverName, path)` or `NameServerConfig::quic(ip, serverName)` entries and pass the resulting `ResolverConfig` to `createResolver`. The server IP is explicit, avoiding a hidden bootstrap DNS query; the separate server name is used for TLS identity verification. The native connection configuration supports nonstandard ports.

Configure only encrypted connections when plaintext fallback is unacceptable. Enabling a feature does not rewrite an application's resolver configuration or OS DNS settings. Resolver errors do not trigger a library-added plaintext fallback.

Use `resolverBuilder(config, timeout)?.with_tls_config(clientConfig).build()?` when an application needs a private CA or mutual TLS. This exposes the same bounded defaults before the native build step. Callers overriding native options own the resulting policy. Keep certificate and name verification enabled; test fixtures install no global CA.

The local checks cover successful DNS-over-TLS, unknown-issuer and wrong-name rejection, authenticated HTTP/2 DNS-over-HTTPS, untrusted HTTPS rejection and rejection of a wrong DNS response content type. Encrypted transport protects the path to the resolver; that resolver still sees queries. DNSSEC validation, HTTP/3 DNS and system split-DNS configuration remain pending.

## Read configured DNS

Enable `systemDns` and call `system::dns::getDnsConfiguration()` from a worker thread. This is a read-only provider snapshot, separate from host resolution and explicit-server record queries. It does not resolve names, activate a resolver service or change settings.

The Linux backend uses an already-running systemd-resolved on the system bus. It pins the current unique bus owner, then reads its DNSEx, FallbackDNSEx and Domains properties. Each server retains interface scope, IPv4/IPv6 address, reported port and optional TLS server name. Domains retain search versus routing-only evidence and provider order. A zero native port remains Some(0), meaning the provider's automatic/default port; it is not a ready-to-connect socket address.

Unavailable services, missing supported properties and invalid provider data return errors. Native bus errors remain available through the I/O error source. Fallback servers distinguish not reported (None) from explicitly empty (Some(empty)). The current backend reports its provider as systemdResolved. The Windows backend below reports a separate adapter view. The macOS backend below supplies a public Dynamic Store view. Other OSes return Unsupported.

This view does not include per-link default-route, DNSSEC or DNS-over-TLS mode settings, other resolver providers, browser-specific DNS or application overrides. It cannot predict every split-DNS decision or establish that traffic was encrypted. Interface indices are transient and scope link-local IPv6 servers. The operation uses three-second bus-method timeouts, not a whole-operation deadline for connection setup and all requests.

`cargo run --features systemDns --example system-dns --offline` prints provider and counts without logging server addresses or domains. The current Linux host check succeeded; Windows/macOS runtime checks remain pending.

On Windows, the same operation reads IP Helper GetAdaptersAddresses. It returns adapter-configured DNS servers and adapter DNS suffixes. Servers retain family-specific interface index, explicit IPv6 socket scopeId and reported port. providerScope retains the native adapter identifier so IPv4/IPv6 rows with differing indices can be grouped with the adapter's suffix. Domain interfaceIndex is the adapter's IPv4 index, or IPv6 index when IPv4 is absent; providerScope preserves their shared association. A missing interface index is unreported, not evidence of a global rule.

Windows does not report fallback servers, routing-only semantics or TLS identity through this call: their fields remain None. An adapter suffix is not a complete global DNS search-order or NRPT policy. Inactive adapter configuration can be included. This snapshot does not include Windows encrypted-DNS policy, application overrides or another process's network compartment. Native buffers/retries/traversals are bounded, with malformed data failing instead of producing a partial success. Windows code and fixtures have been cross-compiled; native execution remains pending.

On macOS, the operation uses public SystemConfiguration Dynamic Store APIs. It reads State:/Network and Setup:/Network global/service DNS dictionaries in one copy request, retaining each native key as providerScope. Runtime and persistent records stay separate; they may contain overlapping or inactive configuration. Lexicographic record order is not resolver priority. Within each dictionary, server/domain order is preserved.

The backend returns configured numeric server addresses, optional ServerPort, interface context when available and numeric/named IPv6 zones. Domains retain their native role: defaultDomain, search or supplementalMatch. The shared role field also distinguishes Linux routing/search and Windows adapterSuffix entries. Supplemental match domains are not automatically labelled routing-only: public data alone does not prove that. Wildcard interface contexts remain unscoped. Unknown fallback/TLS metadata remains None.

This public view omits aggregate private resolver state, resolver/service priorities, multicast/private resolver configuration, encrypted-DNS profiles and application overrides. It is not an implementation of scutil --dns or a prediction of all split-DNS decisions. Framework failures carry dnsProviderError with a native SystemConfiguration code, rather than treating those codes as Unix errno. This blocking provider has no added whole-operation cancellation/deadline.

macOS production code passes a Darwin target build check; native framework execution remains pending. Pure Rust address/interface translation checks run on Linux without pretending to exercise CoreFoundation.

## Inspect socket state

Enable `socketInfo` and call `system::sockets::listSockets(family, protocol, timeout, maxRecords)`. Select ipv4/ipv6 and tcp/udp explicitly, with a nonzero deadline and 1..=16384 record limit. Each call queries one native table; combining calls is not a globally atomic network snapshot.

The current Linux backend uses NETLINK_SOCK_DIAG in the caller's network namespace. Host service sandboxes must permit AF_NETLINK; denied access remains a native error. Records provide local/optional remote endpoint, TCP state where applicable, native state code, interface binding and available native socket identifiers/credential UID. Connected UDP peers are retained. An absent UDP peer does not mean no datagrams were exchanged. An interface binding is not a measured egress route, and missing endpoint scope remains unknown. Future/native unknown TCP state codes are retained, rather than relabelled established or closed.

Kernel errors, malformed/unexpected replies, dump interruption and queue overrun return errors. The deadline applies across the native query/read/decode path, with bounded datagram/aggregate bytes. If more rows exist than the requested limit, the result sets truncated=true. An empty successful table means the native dump completed; it does not mean all processes/namespaces or prior connections were observed.

Native cookies/inodes are not permanent application identities. The Linux proof checked cookies against SO_COOKIE on live sockets, but no BPF collector correlation or cross-reboot identity promise follows from that. Credential UID is not a PID, current process owner or evidence of exclusive ownership; missing inode/UID evidence is not replaced with zero. This operation performs no PID scan, packet capture, DNS lookup, probe or settings change. It does not report transferred bytes or connection history.

Run `cargo run --features socketInfo --example sockets --offline` for count-only output. The Linux native tests exercise TCP listener/client/server and connected/unconnected UDP across IPv4/IPv6, socket-cookie identity and explicit record truncation. The IPv6 fixture reports unavailable on hosts that lack that native capability, so check its output before claiming IPv6 verification. The Windows socket backend below is implemented but native execution remains pending. The macOS socket backend still returns Unsupported; its configured-DNS backend is separate.

Windows socket snapshots use GetExtendedTcpTable/GetExtendedUdpTable with owner-PID table classes. IPv4/IPv6 addresses, ports, TCP state and IPv6 endpoint scope are retained. Listener remote fields are undefined in the native API and are not presented as peers. Windows UDP tables do not expose connected peers, so remoteEndpoint remains None even for connected sockets. Native cookies/inodes/UIDs are not invented.

processAssociations contains reported nonzero PIDs tagged nativeTablePid. This is observation-time table evidence: it does not establish process start time, all descriptor holders, the calling process of a network operation or exclusive ownership. PID zero and uncollected associations stay unknown. Linux socket snapshots currently do not scan processes.

Windows table buffers are capped at 16 MiB and three allocation attempts, with checked row counts/offsets and explicit output truncation. Native calls are synchronous and cannot be cancelled by this adapter; it checks the deadline before and after calls and while translating. A call that finishes late returns TimedOut, but the wrapper cannot guarantee prompt return from an in-flight native call. Use a worker thread. Windows code and native fixtures compile; pure field-conversion tests run on Linux. Actual Windows runtime validation is still required.

## Retain a process lifetime

Enable `processInfo` and use `system::processes::openProcess(processId)`. A successful result owns an opaque native handle or exit monitor; its descriptor/handle is configured to close on exec or be non-inheritable. `identity()` returns the captured PID and native start marker; `isRunning()` checks whether that retained process has exited, rather than looking up the PID again. It means alive, including stopped/suspended processes, not currently scheduled on a CPU. Dropping the handle releases it. No signal, termination, injection or memory-reading operation is exposed.

Linux requires pidfd support and readable kernel procfs metadata. It checks procfs origin, the PID/start field and pidfd target namespace before accepting the marker. Process names are not returned or logged; parsing handles names with spaces, parentheses and non-UTF-8 bytes. The native start value uses linuxProcStartTicks and the reported clock frequency. It is coarse, time-namespace-relative data, not an exact nanosecond identity.

Windows opens a non-inheritable limited-query/synchronize handle, captures creation FILETIME and uses the retained handle for exit checks. windowsFiletime100ns values count 100 ns units from the native FILETIME epoch. Different bases/boot or namespace contexts must not be compared or converted into a supposedly exact common process ID. Identity data alone does not retain the native object.

Opening a PID from a prior socket row does not prove it is still the process represented by that row: it may have exited and the PID may have been reused before openProcess. This API does not promote nativeTablePid into verified socket ownership, an operation actor or an exclusive owner. Native permission/unsupported errors are retained; it never requests elevation or falls back to PID-only identity. Reads are blocking worker-thread operations with bounded metadata size, not a whole-operation cancellation guarantee.

The Linux current-process/controlled-child checks pass, including repeated exit checks, immutable captured marker and close-on-exec. Windows code and the common lifecycle test harness compile; Windows execution remains pending. macOS now has the public libproc/kqueue adapter described below; native execution remains pending. `cargo run --features processInfo --example process --offline` reports only current-process liveness and basis.


## Check a TCP endpoint

`diagnostics::probeTcp(target, timeout)` attempts one handshake with a numeric socket address and immediately releases the connection. It performs no lookup, retry or application exchange. Call it on a worker thread. The target will observe a real connection attempt; only probe destinations the application/user requests.

An invalid zero or unrepresentable timeout returns an outer error before connecting. Otherwise the report retains the target, monotonic elapsed duration and `connection`: success contains the selected local endpoint; failure contains the original I/O error, including its native code when available. Check `connection` to determine success; receiving a report does not mean a successful connection. No diagnostic result is written to disk by the library.

This measures TCP connection setup, not ICMP latency, TLS trust, HTTP health, throughput or general internet access. Native scheduling may exceed the timeout, and there is no cancellation of an in-flight blocking call. Local tests cover handshake/close without application data, refusal/native errors and invalid deadlines. Windows/macOS builds are checked; execution on those platforms remains pending.


With optional `diagnosticsAsync`, `diagnostics::probeTcpAsync(target, timeout).await` returns the same report on the caller's Tokio runtime with I/O and timers enabled. Its cooperative deadline starts when polled, covers connection setup and rejects late completion; the outcome remains inside `connection`. Drop the future to release its owned connection attempt. Cancellation cannot undo packets or a handshake already observed by the peer. No task/runtime is spawned, no target DNS lookup is performed, and no application payload is sent. Runtime stalls can delay return. The blocking function remains available unchanged, with no default runtime dependency.

`diagnostics::probeTcpTargetsAsync(&targets, timeout)` probes1..=256 explicitly supplied numeric endpoints sequentially and returns ordered reports, retaining duplicates and per-target native failures. Invalid count/deadline is rejected before traffic. The timeout is per target; wrap the whole future in an overall deadline when needed. Cancellation stops the current attempt and prevents later ones, but cannot undo traffic already sent. There is no address-range generation, discovery inference or background scan.

Linux checks exercise IPv4/IPv6 handshake/EOF, native refusal, invalid and unpolled no-connect cases, plus a manually polled real loopback attempt dropped before reactor completion and an attempt resumed after its deadline. The latter deliberately stalls the runtime and verifies a `TimedOut` report and peer EOF; it is not a remote packet-loss or blackhole test. Windows tests compile/link and macOS library source checks are separate gates from native execution.

## Inspect one process's socket descriptors

With `socketInfo`, call `system::sockets::listSocketDescriptors(processId, timeout, maxRecords)` on a worker thread. It returns a bounded list of descriptor numbers belonging to sockets visible through that native process query. It does not enumerate every process. Linux checks that procfs and the caller PID namespace match, then reads kernel procfs through an opened directory; macOS uses the public `proc_pidinfo` descriptor-list operation. Windows currently returns Unsupported for this operation; its socket-table PID API remains separate.

Results retain duplicate socket descriptors rather than assuming one descriptor equals one connection. Linux returns the procfs inode for each socket descriptor. macOS descriptor-list rows do not expose an inode and return None. There are no file paths, process names, packet contents, endpoint addresses, byte counters or retained native descriptors in this result. The library never logs/persists the scan or asks for elevation. Native access restrictions and failed/racing reads return errors instead of becoming empty success.

The query scans at most 65,536 descriptor rows and returns at most the requested 1..=16,384 socket records. `truncated` means the output/scan bound was reached; even an empty truncated result is incomplete. macOS conservatively marks a completely filled native buffer truncated. These are snapshots with PID/descriptor reuse races, not process-generation or exclusive-owner proof; a Linux inode match does not prove association with an earlier socket table. No scan automatically joins these records to accounting.

Nonzero representable deadlines are checked before/after native work and during the Linux scan. Blocking filesystem/native calls cannot be forcibly cancelled; elapsed time may exceed the deadline. Linux self-query tests verify TCP/UDP sockets, duplicate descriptors sharing an inode, exclusion of an ordinary file, and output truncation. macOS native ABI compiles; field/size translation fixtures run on Linux, but actual macOS behavior remains unverified. Full macOS endpoint table inspection is still Unsupported.

Run `cargo run --features socketInfo --example descriptors --offline` for an ordinary-account self-query that prints counts only. On macOS run `cargo test --features socketInfo --test descriptors --offline` to verify the native self-query without scanning other users. Stop on native permission errors rather than using sudo to hide them.


## Read the neighbor cache

Enable `neighborInfo` and call `system::neighbors::listNeighbors(system::addressFamily::ipv4, timeout, maxRecords)` or choose ipv6. It reads the current process's visible native cache, retaining interface index, IP address, optional native scope, variable-length link address, normalized state, raw native state/flags and router flag. Missing link addresses remain None; do not assume every link address is an Ethernet MAC. A cache entry does not prove a device is currently present, trusted, reachable or on the route for your connection. No ARP/ND discovery, probes, resolution requests, cache writes or route changes are issued.

Linux uses NETLINK_ROUTE with family validation and the same checked multipart framing/transport as the socket reader. It preserves failed, noArp, permanent and unknown/composite state codes; interface index provides context for link-local IPs, while per-address scope remains unreported. Link-address attributes are bounded to 256 bytes; duplicate required fields or missing IP destinations fail rather than creating plausible rows. This reads IP neighbors, not the bridge forwarding database or every routing/network namespace. Native extended attributes, cache ages and policy routes are outside this model.

Windows uses GetIpNetTable2 and frees the returned native allocation on every successful-call exit path. It preserves IPv6 scope, native state and flags; native unreachable remains distinct from Linux failed. A zero-length physical address remains None, while up to 32 supplied bytes are retained. Documented ERROR_NOT_FOUND means that family has no entries; other native error codes remain errors. Windows allocates the full table inside the synchronous API before output/row-count bounds can be checked, so the library cannot cap that native allocation or cancel the call in progress.

Queries require a nonzero representable timeout and 1..=16,384 output limit. Linux enforces 1 MiB per datagram and 16 MiB aggregate response bounds; Windows rejects implausible counts over 1,048,576 rows and translates only the requested number. `truncated` reports more rows than the output limit. Deadlines are checked during work, but native blocking/scheduling can finish late. Use a worker thread and treat any native error or truncated result as incomplete evidence. The library does not persist these potentially sensitive addresses.

Linux live IPv4/IPv6 reads and wire/error/state fixtures pass. Windows ABI/tests compile; pure state/link translation fixtures run on Linux. Windows native execution remains pending; macOS has the routing-cache adapter described below, with native execution pending. Run `cargo run --features neighborInfo --example neighbors --offline` for a count-only cache read. On Windows use an ordinary account to run `cargo test --features neighborInfo --test neighbors --offline`; do not change permissions to disguise failures.


## Read native route records

Enable `routeInfo` and call `system::routes::listRoutes(system::addressFamily::ipv4, timeout, maxRecords)` or choose ipv6. The response retains destination/source prefixes, optional address scopes, preferred source, table/metric information, native type/protocol/scope/flags, type-of-service selector and next-hop references where available. Native numbers have provider-specific meanings. Source/selector/table fields that a provider does not report remain None.

Linux uses a family-specific rtnetlink dump without restricting it to the main table. Local, rejecting and other native route types remain rows rather than being filtered out. Extended table attributes override the narrow header ID. Missing zero-length destinations become the native unspecified default prefix; missing nonzero-prefix addresses and duplicate modeled attributes fail validation. Native multipath is retained in `nextHops`, including raw hops, interface and flags. Known unicast paths expose weight (native hops + 1); other route kinds retain raw hops without a weight interpretation, because multicast can use it as a TTL threshold. A top-level path stays separately in `directNextHop`, even when native multipath is also present; the library does not choose between them. Cross-family IP gateways are supported. A `nextHopId` is a native reference, not an expanded next-hop object/group.

Windows uses GetIpForwardTable2 and frees its native allocation on all successful-call exit paths. It retains prefix/gateway scope and interface, raw route protocol and metric offset. An unspecified native next hop is represented as no gateway for that direct path. Linux table IDs, route kinds, source selectors and weighted multipath are not invented for Windows rows. Its metric excludes the interface metric; the native u32::MAX unused-metric sentinel is retained. Do not rank routes across providers or compute preference from this value alone. Windows lifetimes, age, origin, publication and loopback booleans are outside this model.

`unhandledAttributes` lists native attribute IDs omitted from Linux translation, including encapsulation, extra metrics and other selectors. Nested path omissions stay on that path. It is an aid to identifying incomplete translation, not a promise that an empty list means complete routing semantics. Policy rules, next-hop group resolution, all compartments/namespaces, multicast/MPLS families, route updates and forwarding predictions remain separate work. Existing `inventory::listRouteSummaries` keeps its earlier simpler contract.

The query requires a nonzero representable timeout and 1..=16,384 output limit. Linux bounds datagrams to 1 MiB and aggregate input to 16 MiB, validates dump identity/completion/errors, and limits a multipath attribute to 4,096 paths. Windows checks its native count/row layout, rejects counts over 1,048,576 and translates only the requested number; the OS allocates its full table before these limits can be checked. Both report output truncation. Synchronous calls/scheduling may exceed the deadline; use a worker thread. Native errors are preserved except Windows' documented ERROR_NOT_FOUND no-entry result. No route changes, discovery probes, logging or persistence occur in the library.

Linux live IPv4/IPv6 reads, wire/error/limit tests, selectors, extended tables, unknown attributes, cross-family gateways and multipath fixtures pass. Windows production/test code compiles; native execution is pending. macOS now has the native routing-table adapter described below, with execution pending; its earlier simplified route summaries remain available. `cargo run --features routeInfo --example routes --offline` prints only counts. On Windows run `cargo test --features routeInfo --lib --test routes --offline` under an ordinary account and preserve permission/unsupported failures as evidence.


## Read interface traffic counters

Enable `counterInfo` and call `system::counters::listInterfaceCounters(timeout, maxRecords)`. It returns cumulative receive/transmit bytes, errors and drops where the native API reports them. It also retains interface index, optional native interface ID, counter width, measurement basis and a local monotonic query envelope. Missing counters remain None; native zero stays Some(0). The query does not capture packets, resolve peers, probe the network, change interfaces, log data or start background work.

Linux uses a checked rtnetlink link dump. It prefers the 64-bit statistics attribute, otherwise retains the native 32-bit counters and labels their width. A link without statistics remains a row with unavailable counters. Short attributes are rejected before extracting fields, avoiding the upstream decoder's zero-padding behavior. These are kernel/driver link counters: Linux receive/transmit errors and drops are distinct categories, not a complete measure of every loss elsewhere in the stack.

Windows reads GetIfTable2/InOctets/OutOctets and interface error/discard fields, retains an available native LUID and releases the native allocation on every successful-call exit path. These are IP Helper interface octets, not process or application payload. macOS uses NET_RT_IFLIST2/if_data64 and retains receive queue drops; sentDrops is unavailable rather than substituting the narrower send-queue-only field. Its buffers are size/version/length checked and retried at most three times if the native table grows. Windows/macOS execution remains pending; both actual native library paths compile.

Do not sum all interfaces into an internet total: loopback, virtual links, tunnels and physical interfaces can observe related traffic more than once. Driver/offload behavior and native byte definitions can differ across providers. Interface indices can be reused, counters can reset and 32-bit values can wrap. The library does not invent interface generations, reset epochs, deltas or rates. The monotonic `queryStarted`/`queryFinished` bracket describes the API operation, not atomic hardware sample time or a timestamp portable between processes/boots. The existing per-process observation core is not automatically populated by these snapshots.

Queries need a nonzero representable timeout and a 1..=16,384 record limit, with explicit `truncated`. Duplicate indices fail validation. Linux bounds input to 1 MiB per datagram/16 MiB aggregate; macOS buffers are capped at 16 MiB with three allocation attempts. Windows allocates the full table inside the native call before output/count validation (a 1,048,576 row sanity bound). Synchronous work can finish late, so use a worker thread. Unknown/unsupported native calls remain errors; use missing/truncated data as incomplete evidence.

Linux tests verify native reads, explicit query timing and a controlled loopback UDP transfer advancing counters without asserting payload equality. Width/unknown/short/duplicate fixtures pass. Windows pure field fixtures and macOS message-header fixtures execute on Linux; they do not prove native OS runtime. `cargo run --features counterInfo --example counters --offline` prints only interface counts. On Windows/macOS run `cargo test --features counterInfo --lib --test counters --offline` under an ordinary account; preserve native failures and do not elevate to disguise them. Packet counters, per-queue statistics, hardware diagnostics, counter reset detection and persistent history remain separate work.


## Connect a TLS stream

Enable `tls`. Build a reusable `Arc` around `protocols::tls::createTlsConfig()` for system certificate verification, then call `connectTls(address, serverName, config, timeout)` inside a Tokio runtime with networking and timers enabled. The numeric socket address selects the destination; the separate DNS name or IP identity is authenticated by TLS. DNS identities must use the native parser's accepted ASCII form (perform any required IDNA conversion before calling). Invalid/empty/oversized identities or zero/unrepresentable deadlines fail before connecting.

The helper's cooperative deadline spans numeric TCP setup plus TLS handshake. It performs no target hostname lookup, retries, plaintext fallback or application exchange. Timeout drops the owned in-progress connection; dropping the pending future also cancels library-owned connection work. Certificate errors remain TLS I/O errors and native TCP errors retain their native code. A late handshake result is rejected rather than returned as success.

System trust setup is synchronous and happens separately when creating the configuration. Certificate verification follows the caller's native trust context: a service account may differ from the desktop user. Platform verification can perform native network/cache/revocation operations, and synchronous crypto/OS verification or a stalled runtime can delay return beyond the requested deadline. This is cooperative cancellation, not a guarantee that OS background verification work can be recalled or interrupted.

The returned Tokio Rustls stream uses ordinary async I/O. Subsequent reads/writes need their own cancellation, deadlines and message/body size limits; the initial handshake timeout does not apply to the entire session. The helper connects directly rather than interpreting system proxy/PAC settings or performing STARTTLS negotiation. Native Rustls and Tokio Rustls APIs remain re-exported for ALPN, private roots, client certificates, servers and upgrades; the caller owns any replacement TLS policy. The default factory uses an explicit AWS-LC provider, safe protocol versions, platform certificate verification and no client certificate, without installing a process-global crypto provider or changing OS trust.

Local Linux fixtures verify unknown-CA and wrong-name rejection as TLS validation failures, private-CA encrypted exchange, preserved TCP refusal, a silent handshake deadline/connection close, and invalid-input no-connect behavior. Test trust is confined to a private client; no test CA is installed in system trust. Windows TLS library/tests compile but have not run natively. The macOS TLS build is not verified here: the crypto dependency's cross C compilation fails with the available host compiler/header setup; a proper Darwin C compiler/SDK or native Mac build is required. Run `cargo test --features tls --test tls --offline` on the target OS as an ordinary user before claiming support. No public endpoints are used by these tests.


## Temporary endpoint blocking

Enable `firewall` and use `control::firewall::{createTransientBlocker, endpointBlock}`. Create a controller, then call `replace(&rules)` with literal IP addresses, nonzero destination ports and `system::socketProtocol::tcp` or `udp`. An empty replacement removes its drops. At most 256 rules are accepted; validation happens before native changes.

Linux requires libnftables.so.1, CAP_NET_ADMIN in the calling network namespace, and native owner-table support. Creation exclusively creates a random owned table; it never adopts an existing table or installs a service. Rules affect locally generated outbound traffic from all processes in that namespace. These are drops only: removing one does not override another firewall's denial. Windows uses the native adapter described below; macOS and other operating systems currently return Unsupported.

Keep the controller alive on its creating thread. On Linux, dropping it, process exit, or a native batch error closes its owner socket and releases its rules. On Windows, closure requests dynamic-session cleanup; BFE/RPC rundown controls cleanup timing. After a native error the controller is unusable; create a new one. Validation and namespace-mismatch failures retain existing rules. This is transient availability behavior, not persistent or fail-closed protection. A broker must authenticate and authorize callers before invoking this API; the library does not elevate or display approval dialogs.

Native libnftables calls are synchronous without a hard deadline. Requests and copied diagnostics are bounded, but native internal allocation occurs before library bounds. Use a worker thread. No app identity, inbound policy, CIDR rules, allow overrides, persistence, capture or service integration is supplied. Fragmentation, offload, NAT, and coexistence with a real host firewall manager are unverified.


## Accept TLS on an existing connection

With `tls`, call `protocols::tls::acceptTls(socket, config, timeout)` on an already accepted Tokio TCP stream. The caller provides an Arc<rustls::ServerConfig> with certificates, private keys, ALPN and client-certificate verification policy. No listener, key loader, certificate provisioning or background runtime is created. No authentication defaults are substituted. A configuration without client authentication does not identify the remote user; application authorization remains the caller's responsibility.

The helper consumes the socket. Failure, cancellation, invalid timeout or deadline expiry drops it. The cooperative deadline starts at this call, excludes time waiting for TCP acceptance, and does not bound later application I/O. Synchronous crypto or custom callbacks may overrun it; late successful results are rejected. The returned native server TLS stream retains access to negotiated ALPN and peer certificates. TLS errors remain native I/O errors, with no plaintext fallback.

Linux local fixtures verify trusted encrypted exchange, rejected untrusted server/wrong name, invalid input and silent-peer timeout with closure, plaintext rejection, cancellation closure, and required client-certificate rejection. Windows production/tests compile; native Windows/macOS execution remains pending.


## Compare interface counter samples

With `counterInfo`, call `system::counters::compareInterfaceCounters(&previous, &current, interfaceIndex, sameCounterEpoch)`. This is pure calculation; it starts no sampler and retains no history. Set sameCounterEpoch only when your collector knows both snapshots are from the same machine, network namespace, interface lifetime and uninterrupted counter epoch. A matching index or native ID alone is insufficient. Unknown continuity returns InvalidInput; the library does not establish continuity for you.

Each byte/error/drop field becomes `counterChange::available { delta, perSecond }`, `unavailable`, or `decreased`. Missing values remain unavailable; true zero deltas remain available zero. Decreases can mean reset, wrap or discontinuity; no wrap amount is inferred. A reset that grows beyond the previous value is undetectable from these samples, which is why external continuity matters. Exact integer deltas are retained alongside floating-point rates.

Rates divide by the difference between local query completion times. Both query durations are returned to expose sampling uncertainty. Native caching and scheduling mean this is an estimate, not an exact hardware rate or physical rate bound. Queries must have ordered, non-overlapping envelopes with positive completion-time separation. Different providers, native IDs (including changes in availability), measurement bases, widths, ambiguous rows or values exceeding a declared 32-bit width are rejected. An absent row returns NotFound even in a truncated result; this does not imply interface removal. No link rates are combined into total process traffic.


## Windows temporary endpoint firewall

The same `firewall` API now uses a local WFP dynamic session on Windows. It needs native BFE access and filter-add permissions, normally an administrator, and rejects thread impersonation. It does not elevate or show a UAC dialog. Windows execution remains unverified: the production adapter and its tests compile and link for x86_64 Windows GNU on Linux.

Each rule selects exact remote IP, remote port and TCP/UDP protocol at ALE_AUTH_CONNECT_V4/V6, with block action, no persistent/boot flags and fresh BFE-generated filter keys. It uses the built-in universal sublayer and modifies only filter IDs created by its own session. Replacement deletes its previous IDs and adds new filters in one native transaction. A native error aborts and closes/invalidate the controller; validation/impersonation rejection leaves old policy intact. The native return code is retained. Transaction-start waiting is set to one second; native RPC operations have no hard overall deadline.

This is outbound connection authorization and native reauthorization, distinct from Linux output packet drops. It does not promise to cut every already-established flow immediately or cover all compartments, forwarding, containers, IPsec/callouts or arbitration with other products. No allow rules or global flush are installed. Dynamic-session teardown/rundown is intended to remove these temporary objects, including process exit; immediate removal after RPC failure/crash is a native proof gate. Persistent/fail-closed protection and app identity remain separate work.


## macOS process exit monitors

`processInfo` uses public `proc_pidinfo(PROC_PIDTBSDINFO)` metadata and a private `kqueue` EVFILT_PROC/NOTE_EXIT registration. It reads start metadata before and after registration, rejects changed markers or already-exited targets, validates the registration receipt and retains the exit monitor. `isRunning()` polls that monitor without reopening the PID. Exit is latched under a lock so repeated or concurrent checks cannot consume an exit and later report the old process alive. No kill, debug/task port, process name, memory or image access is exposed.

The marker basis is macosBsdStartMicroseconds, with 1,000,000 representation units per second. This is native BSD start-time metadata, not a boot-unique ID or proof of microsecond clock accuracy. No private unique-ID APIs are required. Registration and metadata are separate native calls, not an atomic generation query, and a later process open cannot establish ownership of an earlier socket. Permission, visibility, sandbox and process-exit races may return native errors. Calls are synchronous without a whole-operation deadline.

The actual macOS production adapter, native unit checks and common current-process/child lifecycle tests compile. Timestamp validation fixtures execute on Linux; macOS lifecycle/descriptor behavior is unverified. On a Mac under an ordinary account run `cargo test --features processInfo --lib --test processes --offline`, then `cargo run --features processInfo --example process --offline`. The lifecycle test terminates only its own fixture child. Preserve failures rather than running with sudo to conceal permission restrictions.


## Inspect a macOS process socket

With `socketInfo`, `system::sockets::getProcessSocket(processId, descriptor, timeout)` reads one descriptor through public libproc. It returns provider, queried PID/descriptor, IP family, protocol, native socket family and the shared socketRecord with TCP/UDP endpoints and TCP state. Use listSocketDescriptors to discover visible descriptors separately. Linux has the procfs/INET_DIAG adapter described below. Windows returns Unsupported for this operation; its existing socket tables remain available. Global macOS listSockets is still Unsupported.

The association basis is nativeProcessDescriptor: an observation-time PID/descriptor association, not exclusive ownership, process generation or history. Descriptor reuse can race with separate enumeration or process open. Missing peer remains None; unconnected UDP has no TCP state. Unknown native TCP state stays unknown alongside its number. A native IPv6 socket using IPv4 endpoint storage reports logical IPv4 endpoints while retaining nativeFamily. Opaque kernel/socket/control-block handles, buffer contents and names are never exported. No inode/cookie, UID or interface is invented.

Scoped IPv6 uses a checked read of the native embedded-scope mode, with a second socket query bracketed by stable mode reads. Embedded zone bits are removed from the address and exposed as scopeId when nonzero. Mode-read errors or detected changes fail explicitly; non-embedded mode leaves scope unknown rather than guessing. Native reads are snapshots, not atomic with mode changes. Deadlines are checked around native calls; kernel work may return late. Non-IP/unsupported socket kinds return Unsupported; native failures remain errors.

Mac proof gate: first compile and run `cc -std=c11 tests/macos.c -o /tmp/unifinetMacAbi` and `/tmp/unifinetMacAbi` against the real SDK. Then run `cargo test --features socketInfo --lib --test socket --offline` under an ordinary account. Tests inspect only their own loopback TCP listeners/streams, duplicated streams, connected/unconnected UDP and a Unix socket. Linux fixtures and Darwin source checks pass; actual Mac layout/runtime, scoped LAN sockets, sandbox restrictions and PID/descriptor reuse remain unverified. No new dependency, SDK download or privilege elevation is used.


## Inspect a Linux process socket

The same `getProcessSocket(pid, descriptor, timeout)` operation opens an anchored procfs descriptor directory, reads that descriptor's socket inode and searches bounded INET_DIAG family/protocol tables in the calling thread's network namespace. It re-reads the descriptor inode before returning a match. No descriptor is duplicated, no other namespace is entered, and no process or socket is held alive.

The result basis is nativeDescriptorInodeMatch, distinct from macOS's direct nativeProcessDescriptor query. This is an observed inode association; matching reads do not prove continuity through every instant or establish exclusive/historical process ownership. The library does not silently join an earlier socket row to a processHandle. Native socket cookie, inode and credential UID retain their original table meanings.

Each queried table is limited to 16,384 rows and the existing 16 MiB input bound. At most four family/protocol tables are searched, under one deadline; the search stops at a unique match in a complete queried table. Truncation or ambiguous matches fail. A changed descriptor inode returns Interrupted; native permission/exit/metadata failures stay errors. NotFound means absent from the supported named TCP/UDP tables searched here, not proof the descriptor was never a socket. An unbound socket, Unix/raw socket or socket living in another network namespace may have no match. Unsupported IPv6/native queries can also fail; no empty fallback is manufactured. Regular files are Unsupported.

Linux native fixtures pass for own IPv4/IPv6 TCP listener/connected/duplicate descriptors, connected/unconnected UDP, unsupported kinds and closed descriptors. Other-user permissions, cross-namespace socket passing, PID/descriptor/inode reuse and sustained churn remain unverified. Queries are synchronous and may exceed their cooperative deadline. This operation does not capture traffic, read payloads or change settings.


## Read macOS neighbor-cache entries

`listNeighbors` now reads family-specific NET_RT_FLAGS/RTF_LLINFO routing-cache entries on macOS. It returns IP addresses, native IPv6 scopes when available, interface indices, variable-length AF_LINK addresses and raw route flags. It does not resolve names, probe neighbors, populate the cache or change routes. Only link-layer cache entries are included; an IP gateway is not treated as a neighbor link address.

Reachability `state` is unknown, `nativeState` is None and `isRouter` is None: this cache view does not expose those facts. No static/reject flag is promoted into a reachability state. Missing link addresses remain None. IPv6 embedded scope mode is checked before/after the read; conflicting address scopes or interfaces fail. Link addresses may be longer than a six-byte Ethernet MAC. This is a native cache view, not a complete device inventory or proof that a device is present.

Native buffers are capped at 16 MiB and retried at most three times on native ENOMEM growth failures. Version, message length, native error, sockaddr mask/length/padding and link-address lengths are checked. Results respect the requested 1..=16,384 limit and report truncation. Calls use the existing cooperative deadline; kernel calls may return late. Native permissions and errors remain visible.

API correction: `neighborRecord.nativeState` is now Option<u32>. Linux/Windows preserve every existing code as Some(code), including Some(0). Callers must handle None rather than substituting a native zero. No stored-data/IPC schema is changed by this Rust model correction; rebuild source consumers. macOS C SDK layout checks and actual cache reads remain pending. Run the existing `tests/macos.c` SDK gate on a Mac, then ordinary-account `cargo test --features neighborInfo --lib --test neighbors --offline`. Do not use sudo to hide a permission failure.


## Read macOS routing-table records

The same `routeInfo`/`listRoutes` API now reads family-specific NET_RT_DUMP routing messages on macOS. It uses the shared bounded routing sysctl reader and sockaddr validation, retaining host/subnet/default prefixes, scoped IP gateways, interface indices and raw native route flags. Host flags supply full-width prefixes. Compact sockaddr netmasks are expanded with trailing zero bytes; non-contiguous masks or missing masks on non-host routes return Unsupported rather than a guessed prefix.

AF_LINK gateways contribute an interface, without turning their bytes into an IP gateway. If link-address bytes cannot be represented by routeGateway, native slot 1 is recorded in unhandledAttributes. Other unmodeled sockaddr slots are reported by their native RTAX index. Interface addresses are not promoted into preferredSource, and rmx_hopcount is not misrepresented as a route priority. Missing table IDs, source selectors, protocol/kind/scope codes, metrics, next-hop IDs and multipath weights remain unavailable. Raw route flags can identify native rejecting, local, cloned or interface-scoped behavior; the library does not turn reported gateway metadata into a forwarding prediction. Even an empty unhandledAttributes list does not cover omitted native header metrics or policy.

IPv6 uses the same checked scope decoder as Mac sockets/neighbors and brackets the read with stable native scope-mode checks, including for scoped cross-family IP gateways. No route changes, name resolution or probes occur. Output limits and cooperative deadlines match other route adapters; native calls may return late. Windows/Linux routes retain their existing behavior.

The actual Mac production manifest and native source/tests compile; Linux route/neighbor/counter/socket fixtures pass. Actual Mac SDK/native route behavior remains pending. Run the `tests/macos.c` SDK gate on a Mac, then ordinary-account `cargo test --features routeInfo,neighborInfo,counterInfo,socketInfo --lib --test routes --test neighbors --test counters --test socket --offline`. Preserve unsupported/malformed/permission errors; do not change routes to manufacture a passing test.


## Local packet capture

Enable `capture` for `observe::capture::{listCaptureDevices, openCapture}`. Linux/macOS require the native libpcap link library and runtime; Windows requires a compatible Npcap SDK import library and installed runtime. The crate does not install or redistribute a driver. Default builds do not enable capture.

Select a device returned by `listCaptureDevices(limit)` (1–4096), then pass `captureOptions` with an explicit device, nonempty native BPF filter, `snapshotLength` (1–65535 bytes) and requested `bufferBytes` (64 KiB–16 MiB). Only local network interfaces are accepted, plus Linux's aggregate `any` device; remote and auxiliary sources such as NFQUEUE are excluded. The native library enumerates its full device list before the output limit is applied.

`openCapture` requests non-promiscuous capture. Authorize access in the caller/broker before opening. Native permission errors remain errors; Windows Npcap installed with admin-only access may launch its own UAC helper. Opening, enumeration and filtering are synchronous and can wait on native behavior, so use a worker rather than the UI thread. No portable setup deadline is promised.

`pollPacket` returns one borrowed packet or `None` when none is ready. Its data remains valid only while that borrow is held. Dropping the session closes the native handle. No savefile, injection, automatic logging or retry is exposed. Packet debug output omits data, but callers can still read or copy sensitive payloads. A short snapshot can still include credentials or private content.

The filter is installed after native activation: the native buffer may briefly receive unfiltered traffic, although no packets are returned before filter installation succeeds. Filtering is not an authorization boundary. Buffer sizes are requests, not hard total-memory limits; the binding does not expose setter acknowledgements. Activation warnings are treated as errors by the binding.

Lengths and `linkType` describe native capture records, including possible link/pseudoheaders and offload effects; they do not establish physical-wire, application or process byte totals. Timestamps preserve native seconds/microseconds without a monotonic-clock or accuracy guarantee. Statistics preserve raw native counters; availability and filter semantics vary, and zero does not prove no loss. Capture alone does not identify an owning process.

The Linux proof runs only in a fresh user/network namespace and checks its own IPv4/IPv6 loopback UDP traffic, decoy filtering, snapshot truncation, nonblocking reads, statistics and repeated/failed-open handle cleanup. An isolated run timed out waiting for a selected packet and a rerun passed; native delivery timing remains under investigation. Windows/macOS source compilation has passed; native capture runtime, Windows linking and provider approval behavior remain unverified. `cargo test --all-features --offline` also needs the native capture link library installed.


## Packet metadata

Enable `packetInfo` and call `observe::packet::decodePacket(packetFormat, bytes)`. Select the actual `packetFormat::ethernet`, `rawIp`, or `linuxSll` (cooked v1) layout. Native capture DLT values and savefile LINKTYPE values are different namespaces: do not blindly cast either into a layout. Cooked v2, native loopback headers and other layouts need a separate adapter; no automatic guessing is performed.

The result contains source/destination IPs, final parsed IP protocol, optional TCP/UDP ports, and a fragmentation flag. No payload, MAC address, hostname, process identity, local/remote direction or traffic history is returned. IPs and ports remain sensitive metadata. IPv6 scope/interface identity is not encoded in these packet addresses; retain capture-interface context separately. This is packet evidence, not an established connection or authenticated remote identity.

The parser requires complete declared IP/transport lengths, so short capture snapshots may fail even when some headers are present. Errors do not mean no traffic. Fragmented payloads have no ports; there is no reassembly, checksum verification, decryption or application-protocol inference. Unknown IP protocols can retain their numeric protocol with absent ports. Records above 65599 bytes are unsupported; jumbo/offload coverage is not promised. Trailing link padding is allowed by the maintained parser.

Parsing is pure and uses the optional etherparse dependency without opening sockets or starting capture. Unit fixtures cover Ethernet/raw IP/cooked v1/VLAN, TCP/UDP, both IP versions, truncation and fragments. The isolated Linux capture proof also checks exact IPv4/IPv6 UDP endpoints when both `capture,packetInfo` are enabled.


For deliberately short raw-IP snapshots, `decodeIpSnapshot(bytes)` permits missing payload and returns `ipSnapshot { metadata, incompletePayload }`. It still requires complete IP extension headers and TCP/UDP headers; malformed header lengths fail. Contradictory UDP/IP lengths are rejected rather than accepted through the parser's length fallback. `incompletePayload` compares available bytes with the declared IP length, not native capture completeness: retain native captured/reported lengths separately. Caller must correctly remove the link header; this function does not infer that offset. Fragmentation, scope, checksum and ownership limits are the same as the complete-record API. No additional payload retention or allocation is needed. The Linux live proof validates endpoints from 96-byte Ethernet snapshots for both IP versions.


## Destination route lookup

With `routeInfo`, `system::routes::lookupRoute(destination, timeout)` asks the OS for a destination-only outbound route decision, returning `routeLookup { provider, destination, selectedSource, route }`. Linux uses a single bounded RTM_GETROUTE reply, current network namespace and effective UID; it does not dump then approximate the best route. Native errors such as unreachable destinations are preserved. This sends no network probe and modifies no routing settings.

A successful result describes the query context at that moment. It does not predict routing for an application's differently bound socket, source/interface selector, firewall mark, transport ports, cgroup policy, later policy changes or IPv6 zone selection. No implicit process attribution or guarantee of successful connectivity follows. Caller/broker context matters, especially if the caller runs as root. Scope selection and additional selectors are not supported yet. Windows selects an interface with `GetBestInterfaceEx`, then queries `GetBestRoute2` constrained to that interface. These are two native calls and can race with routing changes; the returned route must match the selected interface. The selected source and its reported IPv6 scope are retained separately from the route prefix/preferred-source fields. macOS uses a dedicated nonblocking routing socket with a bounded RTM_GET exchange. PID/sequence matching separates its response from unrelated events; native errors are preserved. It reports no selected source (`None`) because interface-address information is not proof of source selection. Native IPv6 scope mode is checked before and after the query. Windows code and native tests compile/link, but runtime behavior still needs a Windows machine. The blocking native work may overrun the requested deadline, so use a worker thread.

macOS route lookup is implemented and its source compiles, with pure request/reply fixtures checked on Linux. Native runtime and real-SDK ABI checks (`tests/macos.c`) are still pending. Its routing socket is closed on success, error or timeout; unrelated native events are bounded to 64 receive attempts. Socket flags are configured with close-on-exec after creation; no atomic fork/exec inheritance guarantee is claimed.


Enable both `capture,packetInfo` to call `capturedPacket::decodeMetadata()` directly. The native adapter validates record lengths and removes supported native link headers before invoking the short-IP decoder. Supported host layouts are Ethernet (including up to three 802.1Q/802.1ad tags), native raw IP, native IPv4/IPv6, Linux cooked v1/v2 and native NULL loopback. Linux cooked loopback is handled explicitly. Unknown layouts/protocols/hardware types fail instead of guessing; LOOP encapsulation, wireless/MACsec and foreign savefile decoding are not implemented by this bridge. VLAN/interface/direction fields are not returned as metadata.

Native raw IP uses DLT12 on supported hosts; savefile LINKTYPE101 is deliberately rejected here. NULL loopback family encoding is host-specific, including Npcap's documented IPv6 value24, rather than Winsock's value23. This method accepts records originating on the current supported host, not arbitrary imported pcap files. It returns the existing explicit `incompletePayload` result and retains no payload. Native captured/reported lengths remain separate evidence of truncation.

The isolated Linux proof checks both `lo` and `any`, IPv4/IPv6, short and complete capture snapshots, decoy filtering and handle cleanup. Native Windows/macOS provider execution remains pending even though their mapping code compiles.


## Linux process-observation kernel asset

The Aura-owned BPF observation source is available at `native/linux/observe.bpf.c`; see `native/linux/readme.md` for its explicit build requirements and measurement limits. Default Cargo builds do not compile or load it. This is the first native asset extraction toward reusable process-attributed traffic observation, with no standalone Rust loader yet. The existing Aura prototype builds this same source through a compatibility include. An extraction check confirmed all eight program sections stayed byte-identical and the existing nonprivileged proof passed; kernel verification/attachment still requires a separate native runtime proof.


## Native traffic observation host

Enable `trafficObserve` for `observe::traffic::openObservation(&cgroupFile)`. `getCompiledInspection(inspectionOperation::trafficObservation)` reports feature-disabled, Linux compiled support, or an unimplemented target without opening/loading/attaching anything. Compiled support does not establish native privileges, available hooks, a successful load or runtime qualification. Linux builds compile and embed the canonical BPF asset with clang; Linux/libbpf headers, libelf and system libbpf development libraries are required. Native BPF links, BTF and all eight supported hooks must be available. Default builds keep their existing dependency graph and do not compile BPF. Windows/macOS return `Unsupported` for this host operation.

The caller explicitly opens a cgroup v2 directory as a `File`; invalid scopes fail before kernel loading. The library accepts no runtime object bytes/path, requests no elevation, installs no service and exposes no native map handles. Caller/broker authorization and trusted build/package ownership remain required. Programs load from the embedded asset. Partial startup errors release already acquired resources. Cgroup attachment uses BPF_LINK_CREATE directly with no legacy persistent fallback; session drop closes links before loaded programs/maps. Privileged runtime/crash cleanup still needs native verification.

`session.readCounters(sampleIndex, limit)` returns bounded typed accounting samples, measurement context, truncation and five raw loss/unsupported counters. Limits are 1–16384. `sampleIndex` is supplied by the host. Use a fresh accounting session/baseline for every new observation session; do not merge restarted cumulative counters into the previous epoch. Counters and owner evidence are read separately and are not an atomic snapshot. No wall-clock/sample timestamp is synthesized, and there is no hard sampling deadline. Use a worker thread with host resource limits.

Unknown/shared operation identities remain explicit; observed PID/start evidence does not establish exclusive or historical ownership. Zero/invalid socket identities fail validation rather than becoming valid process records. Socket byte basis remains cgroup skb length. Counter/owner/peer/tuple losses are reported for socket counters, per-tuple samples and requested destinations. Native iteration errors are not treated as end-of-map. Binding errors preserve available classification/source; numeric errno is available for direct native syscall failures, while libbpf-rs errors may not expose it.

Nonprivileged checks parse the actual embedded program/map schemas, validate ownership conversion, reject invalid scope and check iteration/error handling. A guarded ignored `dedicatedCgroupObservation` test is prepared for an explicitly supplied non-root cgroup containing only its own root-run test process. Membership is read relative to the pinned cgroup descriptor with symlink rejection and a 4096-byte accepted-input bound; failure output omits member PIDs. The same bounded descriptor-relative reader checks cgroup.stat and requires zero visible and dying descendants, rejecting missing, duplicate or malformed counters. These snapshot checks prevent pathname substitution, not concurrent privileged membership or tree changes. Build under an ordinary account; a privileged runner still needs trusted, protected execution assets rather than running Cargo as root. It is not run by default and has not been executed here. No successful kernel load, live sampling or crash cleanup is claimed for this new Rust host.


Accounting sample, traffic identity, flow and requested-peer record `Debug` formatting omits endpoints, ports, socket cookies, sample markers, traffic totals and PID/start identifiers. Public fields remain raw and sensitive; separately logging/serializing them or native dependency output is not redacted. This changes diagnostic formatting, not returned data or equality.

`session.readFlows(sampleIndex, limit)` returns `flowSnapshot` with per-tuple cumulative byte counts, typed local/remote endpoints, TCP/UDP protocol, optional native socket cookie and `trafficIdentity`. `trafficIdentity::operation { processId, processStart }` records synchronous operation evidence; its start marker uses the snapshot's `context.processTimeBasis`. Shared and unknown identities carry no guessed process ID. Missing socket correlation stays unknown, including races between map reads. Native cookie evidence is provider-scoped; no universal cookie is synthesized for other OSes.

These are observed tuples, not established connections or application actions. One socket can produce multiple peers; do not feed individual flow totals into socket-total accounting or add them to the same socket total. Use the complete tuple, native source/epoch and available cookie as correlation context. The collector rejects fragmented IPv4 tuples and IPv6 fragment/encrypted/unknown-next-header tuples; `unsupportedTuples` remains visible. For IPv6 it walks at most eight hop-by-hop/routing/destination-option/AH headers using bounded native byte loads. Truncated/oversized header chains, invalid AH size/alignment, or excessive depth remain unsupported. It locates visible TCP/UDP ports without validating option semantics, header ordering, checksums or AH integrity, and does not follow inner tunneled packets. Routing-header addresses remain the observed base-header addresses, not a synthesized final destination. No interface/IPv6 zone is supplied in the key, so endpoint `scopeId` stays `None` and link-local addresses cannot be promoted into a uniquely scoped peer identity. Byte basis and non-atomic/truncation/loss limitations are the same as socket counters. Flow samples do not create history or store payloads.

The shared endpoint type is now `system::socketEndpoint`; the existing `system::sockets::socketEndpoint` path remains a compatible re-export when `socketInfo` is enabled. The native flow API does not require socket-table inspection. Linux fixture tests cover native endian/header bounds, both IP families, network-order ports, same-cookie multi-peer distinction and conservative ownership correlation. Native kernel execution of the new Rust flow sampler remains pending.

Unsupported/loss counters count native observation attempts, not distinct missing connections. Zero counters do not prove complete traffic or identity coverage.

`trafficSession.readRequestedPeers(sampleIndex, limit)` returns bounded requested destinations and cumulative native hook request counts, with truncation and losses. Linux preserves the native protocol number; only known TCP/UDP protocols receive interpreted destination ports. Unknown IPv6 zone information remains absent. These are connect attempts or send-request hook observations, including potentially failed requests, rather than established connections, per-destination bytes or every application send. No historical request actor is inferred from the current socket owner. Cookies permit provider-scoped correlation only. Zero loss counters do not establish complete hook coverage.

Linux `missedCounterUpdates` includes packets whose native socket cookie is absent as well as failed counter-map updates. Such packets are excluded from socket totals; no zero-cookie record is emitted. Counts describe missed observations, not the number of missing bytes.

Interface subnet metadata comes from the existing if-addrs backend. `prefixLength` is absent if the reported prefix conflicts with the mask, exceeds the family width or describes a noncontiguous mask. The raw `subnetMask` remains available. Broadcast addresses are retained only when reported; none are generated. On POSIX the backend can substitute a zero mask when a native mask is unavailable, so a reported `/0` cannot establish that the OS explicitly supplied a mask. IPv6 scope IDs remain unavailable. The extra public fields require callers constructing `interfaceAddress` literals to supply them; existing query callers retain the same function signature.

`system::interfaces::listScopedInterfaceAddresses(maxRecords)` reads native address locations separately from the older subnet/state snapshot. Linux preserves each IPv6 address and its native `sin6_scope_id` from the same `getifaddrs` row. A reported zero remains `Some(0)`; IPv4 has `None`. The optional interface index comes from a separate name lookup, can race interface changes and is never substituted for a zone. Names/indices are transient; separate calls are not one atomic network snapshot.

The output limit is 1..=16384. `truncated` reports additional supported rows or the 65536-native-row traversal ceiling. Native enumeration can allocate its full list and block before wrapper bounds apply; this is not a hard allocation/deadline guarantee. The native list is released after copying. Only IP address rows are returned, without probes or settings changes. The existing address/subnet query remains separate and available on all three platforms.

Windows scoped addresses use `GetAdaptersAddresses` unicast rows (`windowsAdaptersUnicast`). The native IPv6 scope is retained independently of `Ipv6IfIndex`; IPv4 uses the adapter IPv4 index. Names are friendly names, with native adapter ID as a fallback, and are not guaranteed unique. The query includes configured unicast addresses without asserting DAD success, preferred status, active connectivity or complete coverage of compartments. Duplicate configured addresses are retained. Native adapter/row versions, pointers, strings and socket lengths are checked; cycles fail explicitly. Address output truncates at the requested limit; traversal ceilings fail rather than silently claiming completeness. The shared adapter allocation is capped at 1 MiB with three growth attempts, but native work has no hard deadline. Windows test executables compile/link here; native execution remains pending.

macOS scoped addresses use `getifaddrs` with checked native sockaddr lengths and the existing macOS IPv6 embedding-mode decoder. The embedding mode is read before and after enumeration; an unknown mode fails explicitly and a changed mode returns `Interrupted`. Conflicting embedded and explicit zones are rejected. Normalized IPv6 zones preserve zero as `Some(0)`; no interface index is substituted. Linux/macOS share owned-list traversal and cleanup, while family/layout conversion stays in each native adapter. The output/native-allocation limits described above still apply. Actual Darwin sources compile, but real SDK and native runtime verification remain pending.

### QUIC

Enable `quic` for Quinn 0.11.12 on a caller-owned Tokio runtime. This feature includes the existing TLS support, with Rustls/AWS-LC and native certificate verification. `protocols::quic::createQuicConfig()` builds system-verifying defaults without client certificates or an implicit application ALPN policy. Trust setup is synchronous and outside connection deadlines. For custom ALPN, private roots or client certificates, configure Rustls explicitly and convert it with Quinn's native crypto configuration APIs. Native Quinn APIs remain available through `protocols::quic::quinn`.

`connectQuic(&endpoint, numericAddress, serverName, clientConfig, timeout)` completes a handshake using an explicitly supplied native configuration. Its verification policy remains the caller's responsibility. `acceptQuic(incoming, timeout)` completes a single incoming handshake using the endpoint's configured server/client-auth policy. Neither function binds an endpoint, loads certificates, sends application data, enables 0-RTT or performs target DNS lookup. Native certificate verification can perform OS network/cache operations. Deadlines are cooperative and synchronous crypto/native work can run late. Invalid/overflowing deadlines fail explicitly; incoming attempts are consumed and refused on invalid input.

The returned native connection supports streams and datagrams according to caller transport settings; their limits and deadlines are separate. Timeout/cancellation drops only the pending attempt and preserves endpoint usability, but native drivers and protocol closing/draining can continue. Callers own endpoint lifetime, connection close and bounded `wait_idle` handling. Native connection/setup errors are retained as `io::Error` sources. Quinn's existing I/O conversion preserves native timeout/reset/abort classifications; wrapper deadline errors are `TimedOut`. The `quic` feature alone does not add HTTP/3; the separate `http3` feature provides that bridge. Only private loopback runtime behavior is verified here; Windows/macOS execution, hostile-peer resource behavior, migration, loss recovery, datagrams and client-certificate exchange remain pending.

### Bounded HTTP response bodies

With `http`, call `protocols::http::readBody(response, maxBytes, timeout).await` or `readBlockingBody(response, maxBytes, timeout)` instead of collecting an unlimited response. Both consume the response and return bytes only on complete success. Oversize bodies return `InvalidData`, including unknown-length/chunked bodies that exceed the limit while streaming; a reported size hint is only an early rejection opportunity. Zero bytes permits an empty body. Partial data is discarded on failure, and fallible allocation errors remain explicit. Native read errors keep their source. Neither helper rejects an HTTP error status, parses text/JSON, writes logs or persists data; inspect status/headers before transferring response ownership.

The explicit timeout covers body collection starting at the helper call, separately from request/connection timeouts. Async reads use the caller's Tokio runtime and a cooperative whole-body deadline. Blocking reads check elapsed time before and after each native read; a native read can finish late, so configure client I/O timeouts and use a worker thread. Zero/overflowing timeouts are invalid. The byte budget limits collected bytes returned by reqwest, potentially already decoded according to native client features. It does not cap reserved vector capacity, native transport/decompression buffers, codec work or total process memory. No partial body is returned after a late native completion.

Reqwest's HTTP/3 path remains disabled because it requires an application-wide experimental compiler opt-in. The separate `http3` feature below uses h3 directly and needs no such flag.

### Direct HTTP/3

Enable `http3` for pinned h30.0.8/h3-quinn0.0.10 over the existing QUIC/TLS features. `protocols::http3::createClientConfig()` builds system-verifying Quinn client defaults advertising only `h3` ALPN. Custom TLS roots, certificates and ALPN remain explicit native configuration choices. Establish the authenticated QUIC connection first with `protocols::quic`; HTTP/3 constructors require Rustls handshake metadata proving negotiated `h3`, without probing another protocol or falling back.

`http3::openClient(connection, maxFieldBytes, timeout)` returns the native `(clientConnection, requestSender)` pair. The caller must continuously drive `clientConnection.poll_close`, typically in an owned task, while requests run. `openServer` returns the native server connection; callers drive `accept` and request resolution. Both consume a connection handle, validate a nonzero field-section limit within the protocol integer range and use a cooperative initialization deadline. Invalid inputs fail before HTTP/3 streams are opened. Native constructor errors remain I/O error sources. Re-exported `h3`, `h3_quinn`, `http` and `bytes` retain the maintained protocol APIs.

Use one logical HTTP/3 driver per QUIC connection; avoid competing drivers on cloned transport handles. Driver shutdown/cancellation, later request/body deadlines, body and concurrency limits, status policy, authority-to-authenticated-identity checks and application authorization remain caller responsibilities. The constructor deadline covers initialization only, not a request. `maxFieldBytes` is the native field-section accounting limit, including protocol-defined per-field overhead; it is not a hard transport/QPACK allocation or process memory limit. Invalid/cancelled initialization drops owned handles; already-sent control frames and native close/drain work cannot be rolled back.

Private loopback checks cover authenticated HTTP/3 request/response bodies, HTTP/3 version/status, ALPN and input rejection before control-stream creation, and oversized response field sections. Windows test executables compile/link but have not run; macOS crypto C-toolchain/SDK and runtime checks remain pending. This does not supply an automatic URL client, redirects, connection pooling/coalescing, proxy discovery, WebTransport, HTTP datagrams or DNS-over-HTTP3.

### DNS over QUIC

Enable `dnsQuic` and configure `protocols::dns::config::NameServerConfig::quic(numericIp, serverName)` through the existing `resolverBuilder`/`createResolver` API. The native default port is 853; connection configuration can explicitly override it. `queryRecords` retains its absolute-name check, whole-lookup deadline and typed errors/results, while the factory retains its bounded 128-response cache and explicit-server/hosts-file policy. No second resolver or application-created QUIC endpoint is needed. Enabling this transport does not activate the separate generic `quic` module, rewrite OS DNS or add a plaintext fallback. Choose only the connection protocols you intend to permit.

Hickory handles dedicated QUIC streams, `doq` ALPN and DNS framing. Private IPv4 loopback fixtures verify a typed record response, zero query IDs, rejection of nonzero response IDs, untrusted issuer/wrong-name failure and mismatched ALPN failure. Existing DNS-over-TLS and DNS-over-HTTPS use the same resolver interfaces. Native Windows/macOS execution, IPv6 DoQ, transport-specific cancellation/draining, loss/migration/resource pressure and client-certificate exchanges remain pending; query timeout stops waiting rather than recalling packets or guaranteeing immediate driver shutdown.

Logging belongs to the consuming app: unifinet installs no subscriber/logger and writes no DNS logs. The pinned native Hickory QUIC stream implementation includes debug events containing serialized DNS bytes. Production global logging must disable DEBUG/TRACE for payload-level targets such as `hickory_net::quic::quic_stream` (INFO or stricter), rather than assuming transport encryption also protects diagnostic output. No global logging or compiler policy is changed by this feature.

### Destination subnet blocks

The optional firewall controller also accepts `subnetBlock { network, prefixLength, port, protocol }` through `endpointBlocker.replaceSubnets(&rules)`. This replaces that controller's entire block set, including earlier endpoint rules. Supply a canonical network base: `192.0.2.0/24` is valid, while `192.0.2.1/24` is rejected rather than silently widened. IPv4/IPv6 prefix lengths are checked, ports remain 1..=65535 and the batch limit remains 256. `/0` explicitly selects every address in its family; `/32` and `/128` select single hosts. No interface/zone or application identity selector is implied.

Existing `replace(&[endpointBlock])` callers remain compatible and are converted to exact host prefixes; `subnetBlock::from(&endpointRule)` permits mixing explicit host rules into a subnet replacement. All validation precedes native mutation, preserving existing policy on invalid input. The same owned transient cleanup, namespace/session scope and native-failure behavior apply. Linux uses nftables prefixes; Windows uses native WFP host-order IPv4 masks or IPv6 prefix conditions. A native batch failure still releases this controller's blocks; this is not persistent or fail-closed policy.

Linux disposable-namespace checks cover multiple addresses inside/outside IPv4 and IPv6 prefixes, family separation for `/0`, UDP/TCP selection, invalid replacement preserving policy, old exact-host conversion and cleanup. Prior endpoint lifecycle/crash and independent-controller proofs also pass after the extension. Windows mask fixtures and disposable-VM enforcement test sources compile/link but are not executed. macOS enforcement remains unsupported.

### Native process executable locations

With `processInfo`, `openProcess(pid)?.image()` returns `processImage { identity, path, provider }` for the retained process handle. A process observed stopped is rejected; native permission/unavailable-data errors remain errors. The path is display metadata, not a signature, content hash, package identity or retained executable-file handle. A process can execute another image while retaining PID/start identity. A privileged policy operation must resolve and authorize its own native application target rather than treating this snapshot as an immutable identity.

Linux uses pidfd target/start-marker checks around an anchored procfs executable-link read, capped at 64 KiB. Link text remains native, including ` (deleted)` and possible non-filesystem names; nothing strips that suffix or reopens/canonicalizes the result. Windows queries the retained limited-query process handle using Win32 image-path format with a 32768-unit UTF-16 cap. macOS brackets `proc_pidpath` with its existing start-marker and retained-exit checks, using the native maximum path buffer. All retain native path encoding, including non-UTF8 Unix bytes and Windows UTF-16 units. These are best-effort snapshots, not atomic exec-generation proof or historical socket attribution. Calls are synchronous and may block; use a worker.

Linux checks cover own/child image reads, process exit, and a controlled same-PID exec to a private test executable followed by unlink: the path changes while start identity stays the same, then the deletion text remains intact. Windows safe decoder/unit/integration executables compile/link, and actual macOS native Rust/test sources compile. Native Windows/macOS execution, broader permissions, namespace/mount changes, rapid exec/reuse races and platform signing/package identities remain pending. No command line, environment, executable contents or automatic logging is added.


### Local client transports

Optional `localIpc` provides `protocols::local::connectLocal(path, timeout).await` on the caller's Tokio runtime (I/O and timers enabled). It returns `localStream`, a native Unix-domain stream on Linux/macOS or native byte-mode named-pipe client on Windows. Both implement Tokio `AsyncRead`/`AsyncWrite`; their native inspection methods remain platform-specific. No runtime, background task, listener, payload, filesystem entry or log is created by connecting.

Unix endpoints must be absolute pathnames without NUL; non-UTF-8 bytes are preserved. Linux abstract sockets are not part of this pathname API. Windows accepts only a bounded `\\.\pipe\name` local namespace (case-insensitive `pipe`), rejecting remote/extended prefixes, NUL, empty or nested names. Native UTF-16 units are retained. The client preserves Tokio's identification-only security QoS rather than granting impersonation-level access to its token. Pipe-busy, missing endpoint and access-denied errors remain native errors without hidden retries.

The timeout starts at first poll, is cooperative, and rejects late native completion. Dropping the future releases owned resources; neither cancellation nor timeout can undo a peer-observed connection. Synchronous Windows open calls or a stalled runtime may return late. Subsequent reads/writes need their own deadlines and message/byte limits. This is a byte transport, without framing, encryption, reconnection, peer authentication or per-operation authorization.

`UnixListener` and Windows `named_pipe` native APIs are available for explicit server construction. This library does not choose production server permissions: Unix requires a protected parent directory and deliberate socket access policy; Windows requires a deliberate DACL and local/first-instance policy. Neither a socket pathname nor pipe name authenticates the server, and client peer identity is not authorization. Authenticate before sending secrets or privileged commands. No endpoint unlink/permission changes or stale-path replacement is performed automatically.

Linux local fixtures cover native byte exchange/EOF, a non-UTF-8 path in a private directory, invalid/absent endpoints, unpolled no-connect, in-flight cancellation and late-result cleanup. Pure Windows namespace fixtures also execute on Linux. Real Windows adapter/test sources compile/link (exchange and busy-error fixture prepared), and the macOS library compiles; native Windows/macOS execution and production authentication/permissions remain pending.


### Local peer evidence

With `localIpc`, `protocols::local::inspectLocalPeer(&stream)` returns tagged `localPeer` evidence without reading identity fields from a message. Unix streams return `unixCredentials { userId, groupId, processId }` through native peer credentials; a missing/zero native PID remains `None`, negative PID is rejected. This works on the client and accepted server stream. Linux uses the maintained Tokio `SO_PEERCRED` reader; macOS uses its native `getpeereid`/effective-peer-PID reader. The calls can describe connection/listener-time credentials, with native namespace scope, rather than the credentials of each later message sender.

Windows client streams return `windowsPipeServerProcess { processId }`. For an explicitly configured connected Windows server pipe, `inspectLocalClient(&server)` returns `windowsPipeClientProcess { processId }`. Both query native pipe handles and preserve native errors; zero returned PID is invalid. A Windows server must reject remote clients in its configuration; this inspection does not prove locality, a SID, session, token rights, signature or process lifetime. It performs no impersonation or process/token opening.

The result is evidence for an application policy, not authorization. Unix credentials can survive peer exit; a PID can be reused, and handles can be inherited/transferred. Opening that PID later does not establish that it is still the original peer. Do not grant privileged operations based only on message claims, a PID, the connection name, or an executable-path snapshot. Apply explicit native user/token policy and per-operation authorization in the host.

Linux tests verify both directions against a separate ordinary child: its deliberately false payload PID does not replace the native PID, and the retained socket still reports the same credentials after the child exits. Windows PID-inspection fixtures compile/link and actual macOS production/test source compiles; execution, credential changes, handle transfer, namespace transitions and production authorization remain unverified.


### Asynchronous WebSocket handshakes

Enable `websocketAsync` for `protocols::websocket::asynchronous`. `openClient(request, stream, timeout)` performs one upgrade on a caller-owned connected Tokio `AsyncRead`/`AsyncWrite` stream and returns the native `(WebSocketStream, response)`. `openServer(stream, callback, timeout)` requires an explicit native header callback for Origin/authentication/subprotocol policy; `NoCallback` explicitly chooses no header validation. Both apply the existing `boundedConfig()` message/frame/write-buffer limits. Native Tokio-Tungstenite APIs and `futures_util` stream/sink utilities are re-exported; no background reader, listener, DNS, dial, retry, redirect or runtime is created.

For secure WebSockets, first authenticate the transport using `protocols::tls::connectTls`/`acceptTls` with the separate `tls` feature, then pass that stream to the upgrade. A `wss` request URI does not itself enable encryption, and these generic stream functions cannot prove that its authority matches the authenticated transport identity. The caller must enforce that association and its proxy/Origin/subprotocol policy. Handshake callbacks should validate headers, not perform privileged actions; per-message authorization remains separate.

Zero/overflow deadlines fail before stream I/O. A cooperative deadline starts at first poll and rejects late completion; error, timeout or future cancellation drops the owned stream. An underlying shared/cloned transport may have other owners. Synchronous callbacks, crypto or stalled scheduling can return late, and an upgrade response or request headers may already be observable by the peer even when the helper reports timeout. Subsequent message I/O, cancellation safety, concurrency, total memory, compression extensions and application budgets remain caller responsibilities. Native handshake errors remain available as the I/O error's source; a failed HTTP upgrade is not silently retried.

Privacy: unifinet installs no logger. The pinned upstream Tungstenite implementation emits serialized client request headers and frame/message contents at TRACE, and close reasons/errors at DEBUG. Production hosts carrying credentials or private traffic must keep the `tungstenite` and `tokio_tungstenite` logging targets at INFO or stricter and avoid indiscriminately logging native response/error objects. This applies to the blocking adapter too; the library does not change process-global logging policy.

Linux fixtures verify both-role frame limits, native HTTP403 error retention, Origin/authorization callback rejection, selected subprotocol and exchange/close; timeout, invalid input, cancellation and a deliberately late callback; and authenticated TLS composition with untrusted/wrong-name rejection. Fifteen affected TCP/UDP/WebSocket/TLS checks pass. Actual Windows test executables compile/link, and the macOS async adapter library compiles without TLS composition. Native Windows/macOS execution and the macOS TLS C-toolchain/SDK gate remain pending.


### Blocking secure WebSocket

With both `websocket` and `tls`, `protocols::websocket::openSecureClient(request, tcpStream, tlsConfig, timeout)` performs a blocking TLS/WebSocket upgrade on an already connected TCP socket. Supply an `Arc` of `protocols::tls::createTlsConfig()` for the system-verifying default, or an explicit native Rustls configuration with its own crypto provider and deliberate trust policy. No global crypto provider is installed or implicitly selected. This helper requires a `wss` URI and passes that URI hostname to the TLS connector. Certificate/hostname verification remains the supplied configuration's policy; it cannot repair a deliberately unsafe custom verifier.

The helper accepts empty or exclusively `http/1.1` ALPN configuration and rejects incompatible alternatives before stream I/O. It performs the RFC6455 HTTP/1.1 upgrade, not HTTP/2/3 extended CONNECT. Native TLS and WebSocket APIs remain in use, with the existing message/frame/write-buffer limits. The returned native connection is TLS-backed; no plaintext downgrade, DNS lookup, dial, redirect, retry, header-authentication policy or application-message authorization is added.

Use a worker and an already blocking TCP socket. A nonzero representable timeout is installed separately on native reads and writes and remains set after success. These settings also affect other native socket clones; there is no restoration of prior timeouts. This is not an overall exchange or handshake deadline: scheduling, synchronous crypto and repeated successful I/O can exceed it. Use the async API for a cooperative whole-handshake deadline. Failure releases the owned handshake state; native interruptions return `WouldBlock` after dropping partial state, and other native WebSocket errors remain available as the I/O error source. Other socket owners can keep the transport alive. Upstream trace/debug privacy restrictions above still apply.

Four Linux fixtures cover private-root encrypted exchange, unknown issuer/wrong name rejection, absent and HTTP/1.1 ALPN, unchanged unset global crypto provider, plaintext/malformed/invalid-deadline/incompatible-ALPN rejection without handshake bytes, retained socket timeouts and release of a stalled native TLS handshake. Nineteen combined protocol/TLS/WebSocket checks pass. Actual Windows fixture executables compile/link; native Windows/macOS execution and the macOS TLS C-toolchain/SDK proof remain pending.


### Routing-policy snapshots

With `routeInfo`, `system::policy::listRoutingRules(family, timeout, maxRecords)` reads a bounded, read-only policy-rule snapshot. Linux uses the existing checked rtnetlink transport; Windows/macOS currently return `Unsupported`. This is separate from route tables and `lookupRoute`: it does not install rules, follow goto/table references or evaluate a socket's forwarding decision.

Records retain source/destination prefixes, table ID, priority, raw action/flags/TOS, interface names, marks/masks, 64-bit tunnel IDs, inclusive UID/port ranges, IP protocol, goto targets, suppressors, layer-3 master indication and rule-origin protocol. Unknown attribute IDs stay visible. Extended table IDs override the narrow header value. Native omissions remain `None`; in particular Linux can omit a zero priority or mark, so omission does not prove that no such value applies. Native all-ones suppressor values are preserved. Unknown actions, inversion flags and unhandled selectors prevent treating these records as a complete policy evaluator. Prefix scope IDs are not inferred.

Limits: nonzero representable timeout, 1..=16384 output records, shared 1 MiB datagram/16 MiB aggregate bounds and 128 attributes per row. Duplicate translated fields, malformed sizes/ranges/families/flags and invalid interface strings fail rather than broadening a selector. Output order is native and truncation is explicit. Queries are synchronous and can finish late; use a worker. Interface strings currently require valid UTF-8. Snapshots are not atomic with route/rule changes; no logging or persistence is added.

Linux tests include live ordinary-account IPv4/IPv6 reads and a disposable user/network namespace proof with real marks, UID/port ranges, interfaces, goto, extended table and 64-bit tunnel selectors. Host routing was unchanged. Twenty-four ordinary checks plus the isolated proof pass. Windows/macOS policy backends are not implemented. The common API compiles for both targets; Windows policy tests compile/link but have not run natively.

### Next-hop objects

With `routeInfo`, `system::nexthops::listNextHopObjects(timeout, maxRecords)` reads Linux native next-hop objects, including IDs referenced by `routeRecord.nextHopId`. It reads all native families because groups can use an unspecified family. Windows/macOS currently return `Unsupported`; invalid timeout/record bounds are rejected before native access.

```rust,no_run
# fn main() -> std::io::Result<()> {
let snapshot = unifinet::system::nexthops::listNextHopObjects(
    std::time::Duration::from_secs(2), 1024,
)?;
println!("{} objects, truncated={}", snapshot.records.len(), snapshot.truncated);
# Ok(()) }
```

Records retain native family/scope/protocol/flags, interface, optional IP gateway, blackhole/FDB roles, group type/member IDs and raw member weight/reserved bytes. High weight bytes depend on kernel ABI/version; do not assume they are valid on older kernels or reuse inline route path weights. `nativeOperationFlags` retains native response evidence. Unknown attribute IDs stay visible; encapsulation, bucket placement and statistics are not translated. Optional `resilient` metadata retains bucket count, idle/unbalanced timer values and elapsed unbalanced time. Timer fields ending in `ClockTicks` are native Linux clock_t ticks, with optional omission distinct from zero; no milliseconds conversion or timer scheduling is inferred. Nested unknown IDs remain visible. No IPv6 zone is synthesized. Snapshot references can disappear or change between separate queries; this API neither resolves them automatically nor predicts forwarding.

Queries are synchronous with cooperative timeouts; use a worker thread. Timeout must be nonzero/representable, output limit 1..=16384. Linux additionally bounds each native datagram to 1 MiB, received bytes to 16 MiB, each object's attributes to 128, resilient nested attributes to 128 and group members to 4096. Oversized/malformed responses and native permission/kernel failures remain errors rather than empty success. No routes, rules, capture, logging or persistence are changed.

The explicit Linux disposable-namespace proof exercises IPv4/IPv6 direct and on-link gateway objects, weighted and resilient groups, blackholes, route ID references and truncation. The same proof verifies resilient bucket count and raw timers using the native clock-tick rate; bucket placement remains separate. These tests do not establish reachability or kernel forwarding selection.

### Asynchronous TCP and UDP

Enable `transportAsync` for `protocols::asynchronous::connectTcp(address, timeout)` and `bindUdp(address, timeout)`. Both take numeric `SocketAddr` values and return native Tokio sockets. `acceptTcp(&listener, timeout)` accepts one native TCP stream and peer address from a caller-owned listener. `protocols::asynchronous::net` and `nativeIo` expose the native socket and asynchronous I/O APIs. The caller supplies a Tokio runtime with I/O and time drivers enabled; the library starts no runtime/task.

TCP setup performs one connection attempt, without DNS, TLS, retries or application data. UDP setup binds a local endpoint without selecting a peer or sending any datagram. Native errors retain their error kind/code. Invalid zero or unrepresentable timeouts fail before native access. The cooperative setup deadline begins on first poll and rejects late completion; native synchronous work/runtime stalls can still delay return. Cancelling releases the owned attempt, but cannot retract already-emitted TCP packets or a connection observed by the peer.

The timeout only covers setup. Returned socket reads/writes/sends/receives have no installed timeout; bound later operations explicitly. Native UDP receive APIs can truncate datagrams when the caller's buffer is too small. Drop the returned socket to release it. Transport connection does not authenticate the peer or establish application health. Native socket methods and their platform-specific options remain available; no common portability guarantee is added for those options.

`connectUdp(localAddress, peerAddress, timeout)` binds and selects a numeric UDP peer under one cooperative deadline. Setup sends no datagram and does not prove reachability or authentication. Failure/cancellation releases its owned socket; later native send/receive operations need separate deadlines and size bounds.

`acceptTcp` borrows the listener; it does not create a listener, authenticate clients or start service tasks. Invalid deadlines are rejected before accepting. Dropping a pending wait or timing out keeps the listener available. Queued clients remain governed by the listener's native backlog; if an accepted result arrives after the cooperative deadline, its stream is dropped. No guarantee is made about queue position, pending clients or hard return timing under runtime stalls. Subsequent stream I/O requires its own bounds.

### Route lookup on an interface

With `routeInfo`, call `system::routes::lookupRouteOnInterface(destination, interfaceIndex, timeout)` to query the native route decision with an explicit nonzero interface index. Existing `lookupRoute(destination, timeout)` retains its destination-only behaviour. Indices are transient identifiers in the caller's native network context, not stable device identities.

Linux supplies `RTA_OIF` with the destination/effective UID; Windows passes the requested `InterfaceIndex` directly to `GetBestRoute2`; macOS supplies `RTF_IFSCOPE` and the checked 16-bit route-header index. Zero is invalid; macOS rejects indices above 65535 before native access. Invalid deadlines and native route/interface errors remain errors. This synchronous query can return late; run it on a worker thread.

An interface selector is separate from an IPv6 address zone, binding a socket, or testing reachability. The API still takes `IpAddr` and cannot represent a destination zone. Source/mark/port/protocol selectors and other network compartments are not implicitly added. Returned route/source evidence remains native, with no copied or synthesized address scope. No packets are explicitly sent and no route is changed.

Linux verification includes a disposable namespace with two virtual egresses and competing IPv4/IPv6 routes to the same destination, proving both explicit selections while preserving the ordinary default lookup. Windows code/tests link and macOS code compiles; native execution and the macOS SDK assertions remain pending.

### Process proxy variables

Enable `proxyInfo` and call `system::proxies::readProxyEnvironment()` for a bounded snapshot of recognized variables in this process. The provider is explicitly `processEnvironment`. Unix queries both lowercase and uppercase HTTP/HTTPS/ALL/NO proxy names, retaining conflicts; Windows environment names are case-insensitive, so it queries the four uppercase forms once. Names describe the queried variable, not a normalized proxy scheme. Unset values are absent, empty values remain present, and raw `OsString` data is preserved without URL validation.

This does not read desktop/system settings, impersonate another user, evaluate PAC or bypass rules, select precedence, resolve a URL, or apply a proxy to any client. Uppercase `HTTP_PROXY` is returned as raw evidence even though some clients intentionally ignore it; callers must follow their selected client's security policy. Sequential reads can race with environment changes. Values are copied by the OS API before enforcing limits of 64 KiB per value and 256 KiB total encoded bytes; this is not a hard native allocation cap.

Values can contain credentials, URLs and private bypass domains. Snapshot/variable `Debug` formatting redacts values. The public `value` field deliberately exposes the raw data to the caller; directly printing or serializing that field is not redacted. The library performs no logging, storage or network requests and does not claim encryption or memory erasure.

### Native proxy settings

With `proxyInfo`, `system::proxies::readProxyConfiguration(timeout)` reads provider-tagged native settings. The first provider returns `nativeProxyConfiguration::windowsCurrentUser`, with auto-detection enabled state, optional raw native proxy/bypass lists and an optional PAC URL. It calls `WinHttpGetIEProxyConfigForCurrentUser`; it does not resolve a target URL, run PAC/WPAD, impersonate a desktop user, apply configuration or fall back to environment variables. Linux currently returns `Unsupported` for this operation; process-environment inspection remains separate on every OS. macOS uses its own provider below.

Windows uses the caller's native identity context. A service is not automatically the logged-on desktop user and may have different or missing settings. `ERROR_FILE_NOT_FOUND` remains a native error, not an invented direct-connection policy. Null native strings become `None`; empty strings remain `Some(empty)`, and raw UTF-16 is preserved in `OsString`. Returned strings are released through the documented `GlobalFree` allocator. Reads enforce at most 32768 UTF-16 units per native string including its terminator; the OS allocation occurs before these checks.

Timeout must be nonzero and representable. It is a cooperative synchronous deadline checked around native work, not hard cancellation; use a worker thread. Configuration `Debug` prints presence flags and redacts raw strings. Accessing or separately printing/serializing public raw fields is still sensitive. Windows native code and fixtures compile/link, but real settings, allocator cleanup and service-context behaviour have not been exercised here.

On macOS, the result is `nativeProxyConfiguration::macosDynamicStore { settings }`, from the raw global `State:/Network/Global/Proxies` entry. This deliberately avoids the normalization and ambiguous empty fallback in `SCDynamicStoreCopyProxies`. Missing/read failures retain a `proxyProviderError` as the I/O error's source, with the native SystemConfiguration status; a missing key is not converted into direct-connection policy.

The macOS view retains stored HTTP/HTTPS/SOCKS enable flags, hosts and ports independently, including disabled/incomplete entries and port zero. It also exposes optional PAC enable/URL, script-presence only, auto-discovery, simple-host exclusions and exceptions. Script contents are neither returned nor executed. Unknown keys identify unhandled data; nested interface/service/supplemental settings are not flattened or interpreted. This is a raw global state snapshot, not user preferences or a per-URL proxy decision.

macOS validates native types, exact integer flags/ports, UTF-16 and NULs. Limits are 128 dictionary keys, 1024 exception entries, 32768 UTF-16 units per string, 255 per key, and 131072 copied units total. Native dictionary allocation occurs before these checks; unknown values are not recursively copied. Debug output redacts values and key names. The library and actual macOS test sources compile; real macOS execution, SDK assertions and cleanup behaviour remain unverified.

### Explicit GNOME proxy settings

Enable `gnomeProxy` for `system::proxies::readGnomeProxyConfiguration(timeout)`. On Linux this reads the caller's GSettings backend using the GNOME proxy schemas and returns `nativeProxyConfiguration::gnomeGSettings`. It does not detect the active desktop or replace the generic Linux `readProxyConfiguration` unsupported result. Other OSes return `Unsupported` for this explicit provider. The separate feature requires native GIO and adds no dependency to the default or environment-only build.

The view contains provider-evaluated mode, same-proxy flag, PAC URL, bypass entries and HTTP/HTTPS/FTP/SOCKS host/port records, including empty hosts and zero ports. It also returns the stored HTTP authentication flag; username/password keys are not requested or returned. The unused HTTP `enabled` key is not interpreted. No PAC is fetched/executed and no client configuration or desktop setting is changed.

Values can include schema defaults and administrative/backend policy. They do not prove explicit user writes, successful reads from every backing store, application behaviour or a universal Linux proxy policy. Sequential reads can race. Missing/incompatible schemas, paths or key types fail before native getters; ports must fit 0..=65535. Limits are 64 KiB per copied UTF-8 string, 1024 bypass entries and 256 KiB total copied strings, after native value allocation. Timeout is cooperative; native work can return late. Run synchronous inspection on a worker.

Debug output redacts stored strings. Tests use synthetic schemas and an explicit in-memory backend, including a schema without credential keys. A separate ordinary-user host read passed with only redacted counts; this does not establish GNOME as the host's effective application policy. KDE settings and per-URL resolution remain separate capabilities.

### Explicit per-URL proxy resolution

Enable `proxyResolve` for `system::proxies::resolveProxyForUri(uri, timeout)`. Linux uses the GIO-selected native resolver and returns its native type plus ordered raw candidate URIs. This is separate from inspecting settings and does not identify a universal KDE/GNOME or application policy. Windows/macOS currently return `Unsupported` for this operation.

This is an active operation: native providers may perform PAC/WPAD, DNS or network work and receive the target URL, including its path/query. Run it in an ordinary-user worker outside the privileged broker. The target must be an absolute host URL without inline credentials or control bytes, at most 8192 bytes before/after maintained URL-parser normalization. No target connection is opened by the wrapper. Native provider work is synchronous and not hard-cancellable; the cooperative timeout rejects late results but cannot stop an in-flight native call. A worker protects responsiveness, not provider execution time or memory.

Candidates retain order, duplicates, unknown schemes and explicit `direct://`; there is no synthetic direct fallback. They remain raw native data for a caller-selected client to validate and apply. Limits are 128 candidates, 64 KiB per string and 256 KiB total, after native allocation. Empty/oversized results fail rather than becoming direct connection. Candidate strings may contain credentials. Debug output redacts them; direct access/serialization of public fields remains sensitive. Native errors retain domain/code through `proxyResolutionError`; their message is deliberately omitted because it can contain target/proxy secrets. The wrapper adds no logging or process-global factory changes.

Linux fixtures use a native simple resolver with synthetic data, validating proxy/bypass/SOCKS order, bounds, redaction and invalid targets. Host default-provider discovery, real PAC/KDE/libproxy/portal behaviour, hard cancellation and native Windows/macOS resolution remain unverified.

An isolated child also exercises the public default-resolver facade after confirming the forced native dummy provider. This verifies integration without using the host's active proxy policy; it is not a KDE/libproxy/PAC runtime proof.

## Passive NetworkManager radio state

Enable `wifiInfo` and call `system::wifi::readNetworkManagerRadioState(timeout)` from an ordinary-user worker. Linux reads existing NetworkManager global software/hardware radio switches, without scans, settings or credential reads. The two booleans are independent sequential observations, not per-adapter connection status or Internet health. Native manager/permission errors remain errors; other operating systems return Unsupported. Deadlines are cooperative and do not forcibly interrupt native connection work.

`system::wifi::readWifiRadioState(timeout)` selects the native radio reader: Linux returns NetworkManager global switches; Windows returns interface GUIDs, raw interface state and per-PHY software/hardware states. Match the provider variant because these scopes differ. Unknown Windows PHY values stay explicit, GUIDs are redacted from Debug, and native errors fail the snapshot. This operation does not read SSIDs, profiles or credentials, scan, request location, or change settings. macOS returns client-vended BSD interface names and `on`/`offOrError` power reports. A false CoreWLAN reply cannot establish that a radio is off. Windows caps copies at 1024 interfaces and 64 PHYs each, after native allocation; no snapshot atomicity or hard cancellation is promised. macOS caps copied interfaces at 1024 and names at 255 UTF-16 units after native allocation. Windows/macOS runtime validation remains pending.

### Passive Linux Wi-Fi devices

`system::wifi::listNetworkManagerWifiDevices(timeout, maxRecords)` reads selected metadata from an existing NetworkManager service. It returns ordinary Wi-Fi devices with a raw state/mode/capability mask, managed flag, native link bitrate in Kb/s and last OS scan time. It never requests a scan or reads AP/SSID/MAC/profile/credential properties. NetworkManager 1.12 or newer is required for the scan-time property; native query failures remain errors.

`nativeInterfaceName` preserves NetworkManager's escaped control-interface name. It may differ from a data-interface name and must not be passed directly to OS APIs as an unescaped name. `lastScanBootMs` is CLOCK_BOOTTIME milliseconds; -1 means never scanned and a nonnegative value does not prove current cache freshness. Link bitrate is not measured throughput. `nativeOwner` and object paths identify observations within the current bus lifetime, not durable hardware identity. The snapshot is sequential, so fields can change between reads.

Use an ordinary-user worker and a 1..=1024 record limit. `truncated` reports another Wi-Fi record beyond that output limit. The reader caps initial replies at 1MiB/4096 paths, properties at 4096 bytes, total replies at 16MiB, paths at 1024 bytes and escaped names at 255 bytes. These checks occur after the D-Bus library receives native messages; they are not a hard memory or cancellation guarantee. Other OSes return Unsupported for this explicit NetworkManager provider; iwd, wpa_supplicant and P2P devices are not covered.

### Cached Linux Wi-Fi networks

Call `system::wifi::listNetworkManagerAccessPoints(timeout, maxRecords)` with `wifiInfo` enabled to explicitly read existing ordinary Wi-Fi device caches. It uses NetworkManager's `GetAllAccessPoints`, including entries whose names are unknown. It does not request scans, change radios, associate, or read saved profiles/passwords. Windows and macOS return Unsupported for this explicit provider.

Records retain their native device/object paths, raw SSID bytes (0..=32, including NUL/non-UTF-8), optional six-byte BSSID, frequency in MHz, signal quality in percent, advertised maximum bitrate in Kb/s, optional announced bandwidth in MHz, raw mode/security flags and last-seen CLOCK_BOOTTIME seconds (-1 means never seen in scan results). Empty native BSSID becomes None; an all-zero address stays explicit. Missing bandwidth becomes None only for the exact native UnknownProperty error; denial and malformed values remain failures. These cached, sequential observations do not establish current presence, connection, trusted identity or safe security. Unknown flags and zero values are retained.

Snapshot Debug prints counts only. Per-record Debug hides SSID/BSSID and object/device paths but still exposes radio metadata. Raw fields remain sensitive data in memory, and callers control display and storage; redaction provides neither encryption nor zeroization. Treat SSID as bytes and escape it when rendering rather than interpreting it as markup or a C string.

Use an ordinary-user worker, a cooperative timeout and 1..=1024 output records. The existing owner, path, property and aggregate reply bounds apply; these are post-receipt bounds, not a hard native memory or cancellation limit. Truncation does not fetch identities beyond the output limit. Provider failures retain only a `networkManagerQueryError` with optional native error name/OS code; private provider messages and raw error replies are dropped. Local invalid arguments and expired deadlines remain local errors. No automatic logging or persistence is added.

### Unified cached Wi-Fi query

`system::wifi::listCachedWifiNetworks(timeout, maxRecords)` selects the native cache provider with `wifiInfo`: NetworkManager on Linux, Native Wi-Fi on Windows. macOS uses CoreWLAN. Match `wifiNetworkSnapshot` for provider-specific metadata and time/security semantics. This operation is an explicit sensitive read, not a requested scan or connection.

Windows can show its location-consent prompt and return access denied. Call from an ordinary-user worker after a relevant user action; the library does not elevate, impersonate, change consent/settings or retry through a privileged account. Native errors, including radio-off/service-unavailable errors, fail the snapshot. The native call is synchronous with a cooperative deadline.

Windows records retain raw SSID bytes, BSSID, interface GUID, driver signal metrics, PHY/type codes, timestamps, capability bits and opaque information-element bytes. Snapshot Debug is count-only; record Debug hides identities and IE contents. These fields remain sensitive raw data; neither redaction nor this library encrypts or erases them. Do not treat cached radio data as authenticated identity, current presence, or a security verdict. Validate IE contents before interpreting them.

The Windows copy is capped at 1024 total records across at most 1024 interfaces, with 4096 native BSS rows per table, 16MiB per BSS table/cumulative BSS replies, 32 SSID bytes and 2324 IE bytes per copied record. Native allocation precedes these checks. Truncation limits copied records, while Windows still returns a full native table. Unknown native type/flag values remain raw. The reported rate-set length is retained but its array is not copied/interpreted pending Windows runtime calibration. Native Windows execution and permission/lifecycle behavior remain unverified.

### macOS cached Wi-Fi observations

`listCachedWifiNetworks` selects CoreWLAN on macOS; `system::wifi::listMacosWifiCache` is also available explicitly. Both read client-vended interface caches without scans, profiles, keychain, association, radio changes or an explicit permission-request API. Use an ordinary-user worker following a relevant user action. The host app owns location consent, signing/sandbox and usage-description setup. Real Mac behavior remains unverified.

A nil cache is an error; an empty set is an empty native cache, without proving nearby-network absence or authorization. SSID bytes and BSSID are optional: unavailable fields do not establish the reason. Some(empty SSID) stays distinct from None. Driver signal/noise, raw channel number/band/width, beacon interval and IBSS response retain their native meaning. No percentage, observation timestamp or security verdict is invented. Native set order is unspecified.

Raw IE data can carry identifiers. The reader deliberately withholds it when SSID is absent/empty or BSSID is absent/all-zero; `informationElementsWithheld` explains that reader decision without claiming denial. Native nil IE data is also None with the flag false. This conservative guard is not independent location-authorization proof and can withhold IEs for an authorized hidden network. No native objects escape the query; returned Rust data remains sensitive. Snapshot Debug is count-only, and record Debug hides identities/IEs while retaining signal metadata.

Limits after native allocation: 1024 interfaces, 4096 native cache objects per interface, 1024 copied records, 255 UTF-16 units per interface name, 32 SSID bytes, 64KiB per IE blob and 16MiB total copied NSData bytes. Errors fail the query; no hard native-allocation or cancellation bound is promised. Unknown channel enum values and raw zero values remain explicit.

### Optional macOS location-status evidence

Enable `wifiAccess` for `system::wifi::readMacosWifiLocationAccess(timeout)`. This optional feature includes `wifiInfo` and adds the maintained Core Location binding on macOS. The result keeps the global `servicesEnabled` switch separate from native app authorization: notDetermined, restricted, denied, authorizedAlways, authorizedWhenInUse or unknown(rawCode). Other OSes return Unsupported for this explicit provider.

This is a sequential current-process snapshot, not a Wi-Fi permission verdict, authorization token, precise-accuracy check or foreground/background eligibility test. It does not inspect another GUI process or automatically relax the cached-IE guard. No coordinates, Wi-Fi cache, manager/delegate, tracking subscription or permission-request selector is used. The packaged app's identity, lifecycle and native policy still matter.

Use an ordinary-user worker: class queries can block, and the deadline only rejects late results. The compatibility class status getter is deprecated in favor of instance/delegate status; it is used here to avoid constructing a run-loop-bound manager for a one-shot library query and to support older deployment targets. A live GUI should use its own native manager delegate for changes rather than poll this API. Native runtime and SDK-gate verification remain pending.

### Current NetworkManager Wi-Fi links

With `wifiInfo`, `system::wifi::listNetworkManagerWifiLinks(timeout, maxRecords)` reads ordinary Wi-Fi devices from the existing pinned service owner. Each record retains the native device state, wireless mode, current bitrate in Kb/s, escaped control-interface name and optional active AP object path. The native root path becomes None; it does not establish radio-off, Internet failure or a particular connection mode. Unknown native states/modes remain raw, and bitrate is not measured throughput.

This query does not enumerate cached APs, read SSID/BSSID or saved profiles/secrets, scan, associate or change settings. AP references can be correlated with a separately requested cache snapshot only within the same bus owner/lifetime; this is not an atomic join or authenticated/durable identity. Fields are sequential and can change during roaming. No connected/Internet-safe boolean is inferred. Other OSes return Unsupported for this explicit NetworkManager provider.

Use an ordinary-user worker with a cooperative timeout and 1..=1024 records. Existing post-receipt bounds apply: 4096 device paths, 1MiB path reply, 4096-byte property reply, 16MiB total replies, 1024 bytes per path and 255 bytes per escaped interface name. Truncation avoids querying extra link properties. Debug hides interface and AP/device paths; errors retain native names/codes through networkManagerQueryError without private native messages. Raw returned references remain sensitive in memory. No persistence is added.

### Current Windows Wi-Fi links

With `wifiInfo`, `system::wifi::listWindowsWifiLinks(timeout, maxRecords)` explicitly queries each selected interface using Native Wi-Fi current_connection. Windows may prompt for location and can return access denied. Use an ordinary-user worker after a relevant user action; the library does not elevate, impersonate, bypass consent, retry through a service, scan or change settings.

Each interface keeps the earlier enumeration state separately from the later connection's native state/mode. None means only ERROR_INVALID_STATE from that query; denial/service/other failures fail the snapshot. Returned attributes retain raw SSID bytes, BSSID, PHY/BSS codes and index, signal quality percent, native rate reports and native security/802.1X/auth/cipher values. Unknown codes and noncanonical BOOL values are preserved. No Internet reachability, trusted identity or security verdict is inferred. Rates stay raw pending native unit calibration; they are not measured application throughput.

The OS allocation includes profile-name storage; this library does not decode or copy that field into its returned model, but cannot prevent it existing temporarily in native memory. No profile/credential lookup is performed. Debug hides SSID/BSSID/interface identity; raw public fields remain sensitive. No encryption, zeroization, logging or persistence is added.

Limits are 1..=1024 output interfaces, 1024 enumerated interfaces, 1MiB per connection reply and 16MiB cumulative successful connection replies, checked after OS allocation. Truncation avoids connection queries beyond the output limit. Native successful allocations and sessions use RAII cleanup; failure output pointers are not treated as owned buffers. Calls are sequential, synchronously blocking and cooperatively deadline-bounded. Other OSes return Unsupported for this explicit provider. Windows runtime, consent and driver/lifecycle gates remain pending.

### Shared current Wi-Fi links

`system::wifi::listWifiLinks(timeout, maxRecords)` under `wifiInfo` selects NetworkManager on Linux, Native Wi-Fi on Windows or CoreWLAN on macOS. Match the `wifiLinkSnapshot` provider variant. This is an explicit sensitive current-link read, separate from cached nearby networks and routine radio state. It can trigger Windows location consent. Call from an ordinary-user worker after a relevant user action; denial remains a failure. No scans, settings changes, profiles, secrets or elevation are performed.

CoreWLAN links preserve optional raw SSID/BSSID/channel, native mode/PHY/security, power, reported service-active, RSSI/noise dBm and transmit-rate Mbps. Nil identities can mean native error, nonparticipation or unavailable access. Zero signal/rate and false service-active also have ambiguous native error meanings; `offOrError` remains explicit. No connected or permission verdict is synthesized. Empty SSID stays distinct from nil, raw unknown enum values remain explicit and nonfinite/negative transmit-rate reports fail. No throughput conversion or security rating is invented.

The Mac reader uses shared-client-vended interfaces in an autorelease pool; no native objects escape. It reads no cache, information elements, keychain, profiles, credentials or location coordinates, and invokes no consent-request selector. The host app owns consent/signing/lifecycle. Limits after native allocation: 1024 interfaces/outputs, 255 UTF-16 name units, 32 SSID bytes, 17 BSSID units and 16MiB total NSData copies. Output limit is 1..=1024; truncation skips sensitive properties beyond it. Calls are sequential and cooperatively deadline-bounded. Debug hides interface/SSID/BSSID identity, while raw fields remain sensitive.

The three providers have different fields, scopes and units. A Linux AP path can reference a separate cache record under the same owner; Windows returns current association attributes; Mac may return unavailable identities without explaining why. Neither sequential native queries nor separate snapshots establish an atomic connection, Internet access or authenticated radio identity. Native Windows and Mac lifecycle/consent/driver execution is still pending.

### Explicit NetworkManager scan request

Enable the separate `wifiScan` feature and call `system::wifi::requestNetworkManagerWifiScan(timeout, nativeOwner, nativeDevicePath)` only after an explicit user action. Obtain the unique owner and ordinary Wi-Fi device path from a recent NetworkManager snapshot. This active operation can cause RF scanning/probes under OS policy; `wifiInfo` status/cache/link reads never call it. The library sends an empty options dictionary, with no directed SSID list, automatic retry, profile/credential lookup, radio enabling, settings change, elevation or consent bypass. Native authorization, busy and service errors remain failures.

Success is only a `networkManagerScanReceipt` acknowledging the request. `previousLastScanBootMs` is the earlier CLOCK_BOOTTIME timestamp (-1 means never), not a completed scan or fresh cache. A later LastScan change can be caused by another scan and is not a per-request completion token. The separate wifiScanAsync observer below can await later native scan evidence. No automatic cache read follows this call.

The expected unique service owner must match the current pinned owner before submission; replacement is not silently accepted. The target must be a bounded non-root D-Bus object path and an ordinary Wi-Fi device. Selected properties/reply keep the existing 4096-byte per-property/method and 16MiB aggregate post-receipt bounds. Owner names are capped at 255 bytes and device paths at 1024. Native LastScan support is required.

Inspect `networkManagerScanError` inside the returned I/O error. `submissionAttempted` is false for backend failures before dispatch, true once a call was attempted. True does not prove the daemon received or applied it; a timeout/lost reply after dispatch also cannot establish cancellation. Do not blindly retry. Invalid timeout and non-Linux Unsupported return before dispatch. Native error names/codes remain in the sanitized cause without raw replies/private messages. Debug hides target paths; raw receipt references remain sensitive.

Use an ordinary-user worker. Native calls are synchronous/cooperative and cannot retract submitted operations. Native RF completion, hardware scheduling and permissions are not verified by synthetic acknowledgment tests. A deliberately ignored native test exists for an explicitly chosen real scan; it has not been run here.

### Await native scan-finished evidence

Enable `wifiScanAsync` for `system::wifi::requestNetworkManagerWifiScanAndWait(timeout, nativeOwner, nativeDevicePath)`. It uses the caller's Tokio runtime with time enabled and creates no runtime. This is an explicit active request followed by observation: subscribe to the selected device's PropertiesChanged and service-owner changes, read a baseline, submit once, require acknowledgment, then observe a strictly later LastScan timestamp. Earlier/equal queued timestamps are ignored. The timestamp is native evidence that a scan finished after the baseline; another client's/background scan can cause it. It is not a per-request causal completion token, fresh-cache guarantee or permission verdict.

Success contains the acknowledgment receipt and observed CLOCK_BOOTTIME timestamp. Errors contain `networkManagerScanWaitError`: `submissionAttempted` becomes true before dispatch and `receipt` becomes Some only after valid acknowledgment. A missing receipt cannot prove the request was not received. A deadline or dropped future cannot retract radio work. No automatic retries, reconnection, cache/profile/secret reads or consent bypass occur.

Command and signal traffic use separate owned D-Bus connections with matching bus IDs checked before submission, so bounded signal queues cannot block acknowledgment. The expected owner is checked after subscribing and before success; loss/replacement fails without switching services. Owner/path references belong to one bus lifetime; do not persist and reuse targets across bus restart.

One deadline covers setup, acknowledgment and observation. Post-native limits: selected RPC replies 4096 bytes, property signals 16384 bytes, aggregate inspected messages 16MiB, 4096 processed signals and 64 changed/invalidated properties per signal. Queue capacities are checked at no more than 32 property and 8 owner messages. Framework setup messages/native allocations precede these checks; no hard native-memory or gap-free delivery guarantee is made. Invalidated LastScan is reread; conflicting updates/invalidation, malformed values, lost streams and oversized messages fail visibly. Dependency drop queues match removal; private-bus cancellation checks verify subscriber connections disappear, without proving hardware cancellation.

Debug and returned errors redact target/provider messages, while raw receipt references remain sensitive. Dependency tracing is separate: native match-rule spans can contain paths, so hosts must filter/redact dependency logs. Real RF completion, permissions, scheduling and service lifecycle remain native gates. Windows/macOS return Unsupported for this explicit provider.

### Windows and shared scan submission

With `wifiScan`, `system::wifi::requestWindowsWifiScan(timeout, nativeInterfaceGuid)` explicitly asks Native Wi-Fi for a scan. Use a canonical 36-character interface GUID from a current radio/link snapshot. Hex letters may be either case; braces, nonhex characters, altered hyphen positions and extra bytes are rejected. The target must still appear in the bounded native interface enumeration before submission. This is a live reference, not retained hardware identity or an authorization credential.

One `WlanScan` is called with null directed-SSID, IE and reserved parameters. Driver/OS policy can send probes; this is not a guaranteed passive RF operation and can temporarily affect latency. Windows may show location consent or deny access. Run an ordinary-user worker after a relevant action; no retry, impersonation, elevation, radio/settings change or saved profile/credential read is performed.

Success is only `windowsScanReceipt`, not scan completion or cache freshness. Errors retain `submissionAttempted` and optional native OS code in `windowsScanError`. A call attempted with a lost/late reply may have affected the radio; never treat timeout as cancellation or retry blindly. Native status is preserved even when its reply is late and the I/O kind becomes TimedOut. The cooperative deadline is checked after native session cleanup too; it cannot interrupt synchronous calls. No completion callback or hidden worker/runtime is created. The existing 1024-interface bound applies after native allocation. Debug hides the target; raw receipt fields remain sensitive. Native consent/driver/lifecycle and actual scan behavior are unverified here.

`system::wifi::requestWifiScan(timeout, &target)` provides shared submission for NetworkManager, Native Wi-Fi and CoreWLAN targets. It delegates once without fallback, automatic cache read or extra completion wait. Match `wifiScanReceipt`: NM/Windows acknowledge submission; CoreWLAN blocks until the native scan returns and retains only its count. A target for another OS returns Unsupported. Target/receipt Debug redacts identity. Windows notification observation and the Linux async observer are separate APIs below.

### Active CoreWLAN scans

With `wifiScan`, use `wifiScanTarget::coreWlan { interfaceName }` with the shared request function, or explicitly call `system::wifi::requestMacosWifiScan(timeout, interfaceName)`. It validates and matches a current client-vended interface, invokes one native scan with no directed SSID and `includeHidden=false`, then returns `macosScanReceipt` with interface name and native result count. Unlike NM/Windows acknowledgment, CoreWLAN's method blocks for the scan and returns a network set. This count-only path does not copy SSID/BSSID/IE properties into Rust, but the native collection exists temporarily. An empty result is not proof of nearby-network absence or permission. Hidden filtering is native policy, not a guarantee about every RF probe.

To explicitly receive network observations, choose `system::wifi::scanMacosWifiNetworks(timeout, interfaceName, maxRecords)` instead. It performs one scan and copies that returned set, not a later cache query. Calling it after the receipt-only function performs a second scan; choose one operation. Native set order is unspecified. The existing optional raw identity model, nil/zero ambiguities and conservative IE-withholding flag apply; no authenticated identity, security rating or universal freshness claim is added. Debug prints counts and redacts target identity, while raw public data remains sensitive.

Limits after native allocation: 1024 enumerated interfaces, 255 UTF-16 units per target/interface name, 4096 native returned networks, 1..=1024 copied records, 32 SSID bytes, 64KiB per IE and 16MiB total NSData copies. Truncation limits copied records, not RF work/native allocation. No native objects escape the public result; autorelease-pool cleanup precedes the final cooperative deadline check. The deadline cannot interrupt the blocking scan and does not prove RF cancellation.

Use an ordinary-user worker after a relevant action. The host owns signing, sandbox, location consent and lifecycle; service/helper permission is not GUI permission. No radio/settings/profile/keychain/credential/coordinate calls, retry, elevation or consent bypass are added. `macosScanError` retains attempted state, native code and a domain category (coreWlan/posix/osStatus/cocoa/other). Arbitrary domain text, NSError objects, localized descriptions and user-info dictionaries are not copied into the error. Late native errors keep category/code while the I/O kind becomes TimedOut. Local errors without NSError have no native category/code. Native framework exceptions/contract violations are not converted into safe status guarantees.

Windows/Linux return Unsupported for the explicit Mac APIs. Mac SDK, RF/consent/driver/cleanup execution remains unverified here; source type-checking is not hardware proof.

### Windows scan notification observation

With `wifiScan`, `system::wifi::requestWindowsWifiScanAndWait(timeout, nativeInterfaceGuid)` registers ACM notifications before one scan request, requires native acknowledgment, then waits for the first selected-interface scan-complete, scan-fail or removal notice. Success is `windowsScanObservation` containing the acknowledgment receipt. Windows notices have no per-request ID: background/other-client scans may cause them. This is sampled native evidence, not causal completion of this exact request, fresh cache contents, atomic device liveness or a gap-free event stream. No cache is read automatically.

Use an ordinary-user worker after a relevant action. This function blocks and creates no runtime or worker; Windows may prompt for location or deny access. Never invoke it from a native notification callback or DllMain. One cooperative deadline covers setup, acknowledgment, observation and teardown. Native calls/teardown cannot be forcibly interrupted, and timeout does not establish RF cancellation. No retry, reconnect, profile/secret/IE read, radio change or elevation occurs.

The callback filters ACM source and interface GUID, copies only scalar notices and the four-byte WLAN scan-failure reason, and uses an eight-entry bounded channel with nonwaiting send. It retains no native notification/payload pointer and performs no native API calls or logging. Other notification payloads, including profile/SSID information, are ignored. Malformed relevant payloads and observed channel overflow fail visibly. The OS must honor its readable native header/payload contract; this is not isolation from a defective native provider.

`windowsScanWaitError` retains attempted state, optional acknowledged receipt, Win32 operation code, distinct WLAN scan-failure reason, notification-loss flag and native close error. The receipt is Some only after valid acknowledgment; absence cannot prove the request was not received. Late results become TimedOut while retaining available native codes and acknowledgment state. Debug hides target identity; no reason-to-description string lookup is performed.

Callback allocation stays stable until successful native unregister or handle close establishes quiescence. Both operations run on the worker without callback-held application locks. Successful close also removes registration. If close fails, `cleanupNativeError` is visible. If unregister and close both fail after registration was attempted, `callbackStateRetained` is true: allocation is intentionally retained until process exit to avoid callbacks into freed memory; native handle cleanup may also remain incomplete. Do not blindly retry such failures. Drop provides the same cleanup fallback during unwinding, when no error can be returned.

Actual Windows RF/consent, callback races and teardown behavior remain unverified here. An ignored teardown-only native test can exercise registration/close without requesting a scan; a separate RF gate observes completion. Non-Windows providers return Unsupported for this explicit API.

### Shared asynchronous scan observation

Enable `wifiScanAsync` and call `system::wifi::requestWifiScanAndWait(timeout, &target).await` from a caller-owned Tokio runtime with time enabled. Use a recent `wifiScanTarget` for the native provider. `wifiScanObservation` preserves evidence: NetworkManager has a later LastScan value, Windows has an ACM completion notice, and CoreWLAN has a returned native result-set count. No common causal-completion, fresh-cache or authorization verdict is invented. The Mac shared path remains count-only; use its separate explicit results operation when deliberately copying identities.

Linux uses its existing async D-Bus observer. Windows/Mac work runs on the caller's Tokio blocking pool, with target sizes bounded before owned worker copies. No private runtime, global worker registry, automatic cache read, retries or fallback are created. The host owns concurrency/pool limits and runtime shutdown. Native returned errors keep their typed provider causes and cleanup diagnostics through the shared function.

The original monotonic deadline covers queueing and native execution/cleanup. An atomic execution gate lets queue expiry/cancellation prevent work that has not started. A deadline timer returns `wifiScanDispatchError::queueDeadlineExpired` while the pool is still occupied; that error means the backend operation was not entered. A worker that starts too late also refuses native execution. Once work has started, native calls are cooperative and can outlast the budget; the shared future keeps waiting for the eventual native outcome/cleanup rather than pretending RF work was cancelled. Caller runtime rescheduling/join delivery can add latency without erasing valid native evidence.

Dropping the future requests abort of queued work, with a race against starting. Started blocking work continues, and its result/cleanup diagnostics are discarded if nobody awaits it. Keep the future alive to retain them. Runtime shutdown can wait for started blocking calls; host shutdown timeouts stop waiting but do not kill those calls. A worker join failure returns `wifiScanDispatchError::workerFailed` with unknown native outcome, without copying the panic payload; the host's panic hook/logging remains separate. Do not blindly retry indeterminate outcomes.

Run this process-scope API in the ordinary-user app/client, not a privileged broker relying on thread impersonation. On Windows it checks the thread actually polling before offload and the worker before native entry: a thread token is rejected, and an unverifiable token query fails closed with a native code. It reads no token attributes or credentials and changes no token. This does not capture identity at future construction, attest process privilege or authorize a remote UI; broker authorization stays the host's responsibility. Other thread-local scopes, such as manually changed namespaces, are not automatically propagated by an async runtime.

Foreign providers return Unsupported, invalid timeout/copy bounds fail before native work, and no RF gate is run by ordinary tests. Real native RF/permissions/identity/lifecycle execution remains pending.

### Explicit interface MTU changes

Enable `interfaceControl` and use `control::interfaces::setInterfaceMtu(timeout, &target, mtuBytes)` only after authorizing an explicit request. Targets retain native scope: `interfaceMtuTarget::linuxLink { interfaceIndex }`, `windowsIpInterface { interfaceLuid, family }` or `macosLink { interfaceName }`. Windows `family` is `system::addressFamily`; its per-family network MTU differs from Linux/macOS link MTU. A foreign target returns Unsupported. No prompts, elevation, automatic retries, persistent profiles or automatic rollback are added.

Success returns `interfaceMtuReceipt` with the requested value and target, acknowledging native success at that point. It does not guarantee persistence, future state, connectivity or interface lifetime. Native device limits/privileges apply; MTU changes can disrupt connections or protocol state. Linux indices/macOS names can be reused; Windows LUIDs are not retained device handles. The embedding application must authorize target and value and handle manager/device changes. Raw target/receipt Debug can expose interface identity.

Windows reads the current native IP-interface row before changing NlMtu (and setting IPv4 SitePrefixLength to zero as required by the OS). This is a whole-row update: it can overwrite concurrent changes, so the host must coordinate writers. macOS sets FD_CLOEXEC after opening its ioctl socket; hosts must coordinate concurrent fork/exec. No network payload is sent explicitly.

Errors retain `interfaceMtuError` with `submissionAttempted`, `nativeAcknowledged` and optional native OS code. Cooperative timeout cannot undo a started change. Late success/failure becomes TimedOut while keeping the native acknowledgement/code. Missing acknowledgement is not proof of no change; inspect state before deciding on retry or restoration. Windows/macOS runtime behavior remains pending native verification; Linux change/restoration was verified only on disposable virtual interfaces.

### Explicit administrative up/down

With `interfaceControl`, call `control::interfaces::setInterfaceAdminState(timeout, &target, state)` with `interfaceLinkTarget::linuxLink { interfaceIndex }`, `windowsLink { interfaceIndex }` or `macosLink { interfaceName }`, and `interfaceAdminState::up/down`. Success returns `interfaceAdminReceipt` acknowledging native administrative state, not carrier, Wi-Fi power, internet connectivity, device removal or later state. Foreign targets return Unsupported. Target indices/names are not retained device identities; raw Debug exposes them.

The caller must authorize and coordinate the change. Bringing an interface down/up can terminate connections, remove addresses/routes or trigger native protocol traffic. Restoring the administrative bit may not restore every side effect. No elevation, persistent profile, retries, target selection or rollback are performed. macOS preserves retrieved non-UP flag bits but its read/modify/write can race concurrent writers; the host must coordinate them. Linux sends an IFF_UP-only kernel flag mask, while Windows uses its native administrative status setter.

`interfaceChangeError` retains attempted/native-acknowledged/raw-code evidence with cooperative deadline semantics. A timeout does not retract a change; inspect state before recovery. `interfaceMtuError` remains a compatibility alias to this same concrete error type. Linux native toggle/restoration passed on disposable virtual interfaces only. Windows/macOS implementations and explicit later-run native fixtures are prepared; native runtime behavior remains unverified.

### Explicit native route add/delete

Enable `routeControl` (also enables native route inspection and interface control) and call `control::routes::changeRoute(timeout, &spec, routeAction::add/delete)`. `routeSpec` uses a canonical destination/prefix, optional same-family next hop (None means on-link intent) and provider-specific context: Linux interface index/table/nonzero priority, or Windows LUID/route metric offset. Host bits and invalid selectors fail before changes. macOS context uses explicit interface index and scoped/global routing key; foreign contexts return Unsupported.

Add requests exclusive creation rather than replacement. Linux deletion first requires a complete bounded snapshot with one matching supported static single-path route; multipath, ambiguous or unmodeled shapes are refused. That preflight is not atomic with deletion: coordinate route writers. Windows deletes by prefix/next-hop/interface; its metric is not a deletion guard. Names, indices, LUIDs and receipts do not establish ownership or retained lifetime. Raw Debug exposes route addresses/selectors.

The host must authorize both operation and full target. Native changes can disrupt routing, native protocol traffic and connections; managers can revert them. No elevation, retries, flush, persistent profile or automatic rollback occurs. `routeChangeError` aliases common `control::networkChangeError`, preserving attempted/acknowledged/native-code evidence and late TimedOut outcomes. Missing acknowledgement does not prove no change. Linux disposable-namespace direct/gateway IPv4/IPv6 proof passed; Windows code/test executables are compile-checked, with native runtime pending.

macOS route changes use `routeChangeContext::macos { interfaceIndex, interfaceScoped }` with a nonzero native16-bit index. Native scope differs from Linux table and Windows metric. Both add/delete preflight a complete bounded route snapshot; existing/ambiguous add keys or unsupported delete shapes are refused. This is not atomic with mutation: coordinate native route and IPv6-scope writers. Scoped IPv6 destinations require explicit interface scope; gateway zones use the selected interface and native embedding mode. Native SDK layout/runtime validation remains pending.

A full macOS routing-socket write acknowledges the native operation. Creation then checks the resulting supported route/interface shape with a bounded snapshot. Post-write query/scope failures keep `nativeAcknowledged=true`; a route may already exist. Do not retry or undo blindly. Native route changes can affect derived cache entries/protocol state; no ownership or future-state guarantee. No automatic profile writes, probes, listeners or elevation are added.

### Runtime address creation

Optional `addressControl` exports `control::addresses::addInterfaceAddress`, `addressSpec` and explicit native `addressTarget`. Linux, Windows and macOS creation support unicast IPv4/IPv6 and preserves host bits. Linux/Windows reject duplicates natively. macOS checks a bounded snapshot before its alias ioctl; that check can race a concurrent writer, allowing an existing alias to be updated. Coordinate native writers. Receipts mean acknowledgement only. Prefix routes/source selection may change; no DHCP/profile changes are explicitly requested. Native DAD may remain pending. Windows `removeInterfaceAddress` checks the exact native row for matching prefix, manual origins and infinite lifetimes, then deletes by native address/interface keys. The check races concurrent writers and does not prove ownership; coordinate configuration writers. Linux removal uses a bounded complete native address dump, refuses peer/unknown/finite-lifetime shapes and primary IPv4 deletion with same-prefix secondary addresses, then submits explicit local/address/prefix selectors. This preflight also races other writers. macOS removal checks exact address presence and native prefix; IPv6 additionally requires known manual flags and infinite lifetimes. IPv4 native queries do not establish creator or lifetime. These checks race other writers and do not prove ownership. Windows uses explicit interface LUID and manual prefix/suffix origin, preserving the native initializer’s infinite lifetimes and ordinary source-selection behavior. Errors can carry `control::networkChangeError`; do not blindly retry an attempted request.

### Linux runtime DNS servers

Optional `dnsControl` exposes `control::dns::setResolvedDnsServers` with a `resolvedDnsRequest` containing an explicit Linux interface index and one to64 unicast server addresses. It replaces that link’s runtime systemd-resolved server list, pinned to the existing service owner. It does not activate a missing service or edit resolver files. Domains, routing policy and encrypted-DNS settings are separate. Other network managers can overwrite the list; acknowledgement does not establish effective resolver policy.

One total deadline covers connection, owner lookup and request waiting. Timeout stops waiting; an attempted request can still apply. Inspect `networkChangeError` before deciding recovery, and never blindly retry or reset the link. No automatic elevation, retry or rollback. Non-Linux hosts return Unsupported for this provider. Debug includes server addresses; apply host logging controls.

### Windows static adapter DNS servers

`dnsControl` also provides `setWindowsDnsServers` with `windowsDnsRequest`:explicit interface LUID, `windowsDnsFamily` and one to64 same-family numeric servers. Link-local IPv6 servers are currently rejected because no native scope syntax is exported. The adapter converts LUID to native GUID and dynamically detects the setter; missing exports return Unsupported. Only static NameServer and family flags are selected. Domains, search lists and registration settings are not explicitly changed. This is a Windows native static setting, not the Linux runtime-only contract.

Synchronous native calls cannot be cancelled; a late successful call reports acknowledged change evidence. No implicit reset, elevation, retry or rollback. Coordinate configuration writers. Windows live mutation/recovery qualification remains pending; use a disposable test environment.

### macOS persistent service DNS servers

`setMacosDnsServers` accepts an explicit existing service ID and numeric servers. It requires an existing DNS protocol configuration, locks preferences without waiting, preserves other dictionary entries and replaces only ServerAddresses. It commits persistent preferences and separately requests active application. No automatic protocol creation, elevation or rollback.

On failure inspect `macosDnsChangeError`:preferencesCommitted, applyAcknowledged and cleanupFailed are independent evidence. A failed apply or late deadline can leave committed settings. IPv6 link-local servers are currently rejected. Native calls are synchronous and cannot be retracted. Live macOS qualification and exact restoration testing remain pending; do not assume acknowledgement means effective resolver use.

### NetworkManager saved-profile activation

Optional `wifiControl` exports `control::wifi::activateNetworkManagerProfile`. Supply the current native unique owner, exact saved profile path and exact device path. The provider compares the existing owner and submits ActivateConnection with automatic AP selection. It does not read secrets or create profiles; native secret agents and permissions still apply. It can replace an existing active connection.

Receipt contains native owner and active-connection object path, not association, IP or Internet readiness. The selected profile’s type/security is enforced by NetworkManager; this explicit provider API is not a Wi-Fi-only validator. One total deadline covers connection/lookup/submission waiting; timeout cannot retract an attempted activation. No elevation, retries, disconnect-on-timeout or rollback. Profile paths are sensitive in Debug. Native live activation and completion observation remain unverified.

`wifiControl` also exposes `connectWindowsProfile`:explicit native interface GUID and existing saved profile name. It requests infrastructure/profile mode without reading credentials or creating profiles. The native session is closed after submission; receipt is request acceptance only. No connection-completion observation or disconnect-on-timeout. Native authorization and profile policy apply. On close failure after accepted submission, error evidence retains acknowledgement. If both the operation and close fail, the original operation error takes precedence.

### macOS exact cached-network association

`associateMacosNetwork` takes an explicit interface, raw SSID, unicast BSSID and expected open/WPA2-personal/WPA3-personal security. Password is a separately borrowed optional string, excluded from request metadata and errors. Native NSString/framework copies are not guaranteed zeroized. WPA2 currently accepts ASCII passphrases8..63bytes or64hex keys; WPA3 accepts UTF8 credentials1..63bytes. Enterprise and WEP require separate future support.

The adapter reads bounded native cache without an active scan, refuses missing/private identities, security mismatches and duplicate matches, and retains the selected network during association. Advertised security is not proof of AP identity. CoreWLAN may prompt for administrator approval and can block beyond the deadline. A successful native association does not establish IP/Internet readiness. No automatic profile/keychain edits are requested, but native persistence behavior is not runtime-verified.

`macosAssociationError` retains attempted/acknowledged status and bounded native error domain/code, without localized descriptions or userInfo. A late operation may have changed the current connection; no rollback or automatic disconnect is performed. Native macOS runtime qualification remains pending.

`disconnectWindowsWifi` explicitly submits WlanDisconnect for one current native interface GUID. It is never called automatically on connection timeout. Native acceptance does not prove completed disconnection; applications may lose connectivity. Native authorization applies. No retries, profile deletion or rollback; close failures after acceptance retain acknowledgement evidence.

`disassociateMacosWifi` explicitly calls CoreWLAN disassociate on one current named interface. Its native method returns void:the receipt’s nativeCallReturned field is not confirmation of disconnection. A late call can have acted; error evidence retains attempted=true and nativeAcknowledged=false. No automatic timeout disconnect, profile deletion, retry or rollback. Completion must be observed separately.

`deactivateNetworkManagerConnection` accepts a pinned native owner and explicit active-connection object. It submits DeactivateConnection without deleting a profile or shutting down the device. It can interrupt connectivity; native authorization applies. Receipt success means acknowledgement only, not completed disconnection. Total deadline covers waiting, not remote cancellation. Never retry or deactivate implicitly after an activation timeout.

`getNetworkManagerConnectionState` reads State from one pinned active-connection object. It preserves unknown numeric states, checks the service owner before and after the query, and bounds waiting with one deadline. Missing objects and owner loss are errors, never inferred disconnections. An activated value describes NetworkManager state; it does not prove Internet access, every historical transition, or causation by your request.


## Bounded NetworkManager connection observation

With `wifiControl`, call `control::wifi::observeNetworkManagerConnection(timeout, &receipt)` on a worker thread for an already-returned active connection. It reads a baseline then retains native `StateChanged` state/reason pairs during the remaining window. Unknown native values stay explicit. It does not activate, disconnect, read secrets or test Internet access.

Success means the window ended with a baseline available; it does not mean connection completion. Baseline and queued signals are not atomic: `baselineOrderingUncertain` is explicit. Events before subscription and events still queued at the deadline are outside returned evidence. There is no complete timeline or request-correlation guarantee. Callers must not treat an earlier queued activated event as proof of current connectivity.

Provider loss, stream failure, invalid evidence and retention limits return an `io::Error` containing `networkManagerObservationError`; downcast its inner error to inspect `partial` and `stop`. A deadline before the baseline returns the same typed partial error. Limits are 128 retained events, 4096 bytes per decoded signal and 1 MiB retained signal framing; each subscription queue holds at most eight messages. Native transport allocation occurs before decoder size checks. Separate command/signal connections avoid signal backpressure blocking query replies, but do not guarantee loss-free delivery. Windows/macOS return Unsupported for this provider-specific operation.

## Bounded Windows connection observation

Enable `wifiControl` and call `control::wifi::observeWindowsConnection(timeout, interfaceGuid)` on an ordinary worker thread. Select an explicit GUID from current WLAN interface metadata. The operation registers only ACM notifications, reads an interface-state baseline, and collects up to 128 selected connection events during the remaining window. It does not connect, disconnect, scan or read profiles/credentials. Event records exclude profile names, SSIDs and XML.

Success means the window ended, not that a connection succeeded or Internet access exists. Native connection codes/reasons/mode/BSS/security/flags stay explicit; an attempt-failure notification need not be the final outcome. Events are interface-scoped and cannot be correlated to a particular caller request. Baseline and queued events are not atomic (`baselineOrderingUncertain`); events before subscription or queued at the window boundary are outside returned evidence.

Adapter removal, malformed evidence, the 128-event cap, or overflow of the eight-event callback queue produces an error containing `windowsConnectionObservationError`. Its `partial` retains the baseline and accepted events; `notificationLoss`, `nativeOsError`, `cleanupNativeError`, and `callbackStateRetained` preserve uncertainty. Unregister/close occur outside the callback. If both native teardown operations fail, callback memory is retained to prevent use-after-free; the error reports this. Native setup and cleanup calls can exceed the cooperative window. Automatic retry, disconnect and elevation are never performed. Other platforms return Unsupported.

For a later ordinary-account Windows runtime check, run `tests/native/connection.ps1 -interfaceGuid '<current WLAN GUID>'` from the repository root. It checks native callback registration/teardown and three read-only observation windows. It makes no RF scan or connection-change request. A quiet window with zero events is valid; it does not qualify real transition, service-failure or callback-concurrency behavior. This script has been prepared and compiled test targets link, but it has not been executed on Windows.

## macOS hints and unified connection observation

With `wifiControl`, `control::wifi::observeConnection(timeout, &target)` dispatches explicit `connectionObservationTarget` values: `networkManagerActive(receipt)`, `windowsInterface(guid)`, or `macosInterface(name)`. Match the returned `connectionObservation` provider variant. Errors preserve the provider's existing typed partial evidence without wrapping it in a different error. A provider unavailable on this OS returns Unsupported. The API does not guess targets or make different OS evidence interchangeable.

`observeMacosConnection(timeout, name)` uses its own CoreWLAN client and delegate, without replacing the application's shared-client delegate. It subscribes to link/power changes, reads a scalar power/service-active/mode baseline, and retains up to 128 hints through an eight-item callback queue. It never reads SSID, BSSID, profile XML or credentials. A change hint contains no new link state, reason code or request token; `reportedServiceActive` is not association or Internet readiness, and power `offOrError` remains ambiguous.

Call from a worker while the host's native event loop runs. Apple documents `com.apple.wifi.events` for event monitoring; the embedding application's signing/entitlement configuration must satisfy the OS. The crate does not install entitlements, sign the host, request consent, start a GUI event loop or bypass native restrictions. Subsystem interruption/invalidation stops the window with explicit partial evidence; no automatic resubscription follows. Registration/cleanup native NSError domain/code are separate from POSIX errors and exclude descriptions/userInfo. Failed cleanup, queue overflow, malformed hints and retention caps remain errors. Native calls can exceed the cooperative window. Baseline/event ordering and events before subscription/queued at the boundary remain uncertain.

For later macOS qualification, build `cargo build --locked --features wifiControl --example connection` on the Mac. Inspect the template `tests/native/wifi.entitlements` and use the host's appropriate signing configuration; merely declaring a key does not prove that macOS grants it. Do not modify the system trust store. Run `sh tests/native/connection.sh /absolute/path/to/target/debug/examples/connection en0` with an actual Wi-Fi interface name. The Rust example runs the main Core Foundation loop while three read-only worker windows execute. It prints only event counts. A quiet window can prove setup/baseline/cleanup, not delivery of a real transition. Native macOS signing, selectors against the Apple SDK, callback threading and real transition/subsystem-loss behavior remain unverified here.

## NetworkManager VPN inventory

Enable `vpnInfo` and call `system::vpn::listNetworkManagerVpnConnections(timeout, maxRecords)`. It reads NetworkManager active objects reporting `Vpn=true` or connection `Type=wireguard`, including connection attempts. Each row preserves the native active-object path, connection type, VPN flag, raw connection state, optional plugin VPN state, and IPv4/IPv6 default flags. Unknown state numbers remain unchanged; WireGuard does not receive a fabricated plugin VPN state.

This provider does not enumerate unmanaged WireGuard, other VPN applications/managers, every tunnel interface, inactive profiles or proof that traffic is encrypted. A zero-row result means no matching objects from this NetworkManager query. Fields are sequential observations; even an unchanged provider owner does not make the snapshot atomic or predict traffic routing. Credentials, peer keys, connection names/UUIDs, settings, banners and configuration files are not read. The operation makes no connection or settings change.

`maxRecords` accepts 0 through 4096. A matching record beyond that output bound sets `truncated`; zero can therefore return an empty truncated result. Native list decoding is limited to 4096 paths, 64 KiB per property reply and 1 MiB aggregate property framing, checked after native transport allocation. Oversized/malformed/duplicate/missing evidence and changed provider ownership fail the query rather than returning a misleading empty snapshot. One asynchronous deadline covers connection setup and all property calls. Use an ordinary worker for the synchronous facade. Other OSes return Unsupported for this provider-specific function; their adapters are separate work.

`cargo run --locked --features vpnInfo --example vpn` performs a read-only query and prints counts only. It does not display local identifiers or require sudo.

## Windows RAS session inventory

With `vpnInfo`, call `system::vpn::listWindowsRasConnections(timeout, maxRecords)` from a worker. It enumerates active RAS rows, then reads their native status. RAS includes dial-up/non-VPN sessions and excludes VPN implementations outside that provider; neither a row nor a connected native state proves traffic coverage or encryption. Unknown state/substate values and the connection's native error code remain unchanged. A failed status API call is an `io::Error`, distinct from a successful call returning a nonzero connection error.

Records contain native device type, optional nonzero entry/correlation GUIDs, subentry, flags and raw state/error fields. Names, phone-book paths, phone numbers, device names, endpoints and borrowed handles are not exported. Debug redacts string identifiers. Native enumeration/status buffers still receive OS-provided private metadata and are temporary; secure erasure is not promised. GUIDs are metadata, not authorization or lifetime proof. Enumeration and later status reads are not atomic; a reused native handle can change association. Missing/invalid native handles fail the query rather than producing a fabricated disconnected state. No enumerated connection is dialed, hung up, closed or owned by the caller.

Output accepts0..4096 with explicit `truncated`. Native enumeration is limited to4096 rows and3 resize attempts; malformed counts/byte sizes, null/duplicate handles and non-growing buffers fail. A deadline is checked around blocking native calls; it cannot cancel them. Successful late results are rejected; native API failure codes remain available. The current adapter uses modern versioned RAS structures, with no downgrade to older structures. Other operating systems return Unsupported for this provider-specific operation.

For later Windows verification, run `tests/native/ras.ps1` or `cargo run --locked --features vpnInfo --example vpn` under an ordinary account. They only print counts and perform read-only native queries. The Windows test/example executables link here, but neither has run on Windows. Full-layout checks in `tests/ras.c` require a current x64 Microsoft SDK (`cl /std:c11 /W4 /WX /c tests/ras.c` from its developer prompt). This machine's older MinGW RAS header validates only shared prefixes, not the modern correlation-ID/status-substate tails.

## macOS service inventory and unified VPN dispatch

With `vpnInfo`, `system::vpn::listMacosConnectionServices(timeout, maxRecords)` reads configured PPP/IPSec services visible in the default SystemConfiguration preferences. It returns service ID/type, reported enabled flag and optional raw connection status. PPP status uses a status-only reference with no callback or scheduling; IPSec status remains None because this adapter does not assume unsupported status coverage. PPP can also be non-VPN. These are configured services, including inactive ones, unlike the active-session scopes of the Linux/Windows providers. Other applications' Network Extension tunnels and every virtual interface are outside this list.

No service names, configuration dictionaries, connection options, credentials, endpoints or private preference files are read. No preference lock/write/commit/apply or connection start/stop is performed. Service IDs are native metadata, not authorization; Debug redacts them. Fields are sequential, not an atomic snapshot. Output0..4096 has explicit truncation. Native arrays above4096 entries fail; strings are bounded to256 UTF-16 units per ID,128 per type and512Ki UTF-16 units aggregate. Native allocations precede these checks, so they are not a hard process-memory ceiling. Missing/malformed/duplicate retained evidence and invalid PPP service status fail rather than becoming an empty/disconnected result. Unknown status numbers remain raw. Framework errors carry `macosServiceQueryError.nativeCode` as SystemConfiguration codes, not POSIX errors. Native calls can exceed the cooperative deadline.

`listVpnInventory(timeout, maxRecords, provider)` offers explicit `vpnInventoryProvider::{networkManager, windowsRas, macosServices}` dispatch. Match the `vpnInventory` response variant and preserve its scope; the function does not claim equal or comprehensive VPN detection. Provider errors remain unchanged. A provider unavailable on this OS returns Unsupported.

For later ordinary-account macOS verification, run `sh tests/native/vpn.sh` from the repository root. It first checks `tests/vpn.c` against the Apple SDK, then runs an explicitly ignored read-only service test. `cargo run --locked --features vpnInfo --example vpn` also selects the native provider and prints counts only. The actual Darwin source/test/example type-checks here, but Apple SDK compilation and native execution are unverified. A zero-service result would qualify only the configured-service scope, not absence of VPN traffic.

## Native interface kinds

Enable `linkInfo` and call `system::links::listInterfaceKinds(timeout, maxRecords)` on a worker. Its provider tag defines the numeric namespace: Linux `nativeType` is ARPHRD and optional `nativeKind` is IFLA_INFO_KIND; Windows uses IF_TYPE plus `nativeTunnelType` only for IF_TYPE_TUNNEL; macOS uses IFT from public routing-interface data. Raw unknown values remain available. Linux unknown ARPHRD values are read directly from the wire because the upstream enum otherwise normalizes them.

This lists native type evidence for all visible interfaces. A missing kind, an Ethernet type or a missing TunnelType does not prove physical hardware or absence of a VPN. A tunnel/encapsulation type does not prove encryption, traffic coverage or ownership. No interface-name heuristic is used. Native data beyond these selected fields is not interpreted. There is no interface creation/configuration, packet I/O, address/route change or background monitoring.

Indices are transient and can be reused. Windows `nativeInterfaceId` is the interface's native LUID when nonzero; it differs from RAS logon-session metadata. Queries and later joins to counters/addresses are not atomic or retained lifetime references. Monotonic query timestamps bound local work, not a simultaneous kernel/hardware sample.

Use a nonzero timeout and1..16384 record limit; truncation is explicit. Linux reuses checked kernel-unicast/sequence/multipart/error framing, with1MiB datagram/16MiB aggregate bounds and strict duplicate/string/nested-attribute checks. Netlink socket access is required; the library does not relax a host service's sandbox. Windows copies a bounded prefix after GetIfTable2; the OS allocates the full native table before its1,048,576-row scan bound. macOS uses the existing bounded NET_RT_IFLIST2 reader. Native calls/allocations can exceed a cooperative deadline or occur before copy bounds. Native Windows/macOS runtime remains unverified.

`cargo run --locked --features linkInfo --example kinds` prints provider/counts only. Linux live query and bounded-read test pass here. Later ordinary-account gates are `tests/native/kinds.ps1` on Windows and `sh tests/native/kinds.sh` on macOS. `tests/kinds.c` checks the consumed native field widths, including Linux's raw ARPHRD offset; Linux/MinGW compilation passes, Apple SDK compilation is pending. These gates do not create tunnels or change networking.


## Owned packet devices

Feature `tunnel` exposes `control::tunnels::createPacketDevice(name, layer)` and an owned `packetDevice`. Linux supports exclusive nonpersistent TUN (`packetLayer::ip`) and TAP (`packetLayer::ethernet`); Windows and other platforms currently return Unsupported. Requires native privilege. Linux creation leaves the interface down; creation does not configure addresses, routes, DNS or encryption. Dropping closes its queue; external privileged changes or retained external resources can alter cleanup. No descriptor/clone is exported.

`tryReceive(maxBytes)` and `trySend(protocol, bytes)` are nonblocking, with 1..=1MiB packet bounds. WouldBlock is caller-controlled retry/wait; no implicit deadlines or background thread. Linux packet-information headers stay internal; receive returns EtherType and complete payload, or an error if truncated/unknown flags. A truncation error consumes the packet. Packet Debug excludes bytes. Send success means kernel injection only; partial writes are errors and must not be retried as suffixes. IPv4/IPv6 EtherTypes only for IP devices; payload validation is delegated to the kernel. These APIs do not implement VPN encryption. Native runtime proof remains pending; tests/native/tunnels.sh runs a prepared isolated lifecycle gate, requiring /dev/net/tun.

macOS `tunnel` now implements privileged raw utun for `packetLayer::ip`, with explicit canonical `utunN` names. TAP remains Unsupported. It validates the created native name, uses nonblocking recvmsg truncation detection and translates network-order Darwin families into EtherTypes. Closing starts native cleanup, which can be asynchronous. No NetworkExtension entitlement or ordinary-user permission bypass is provided. Darwin socket creation and fcntl CLOEXEC are separate calls: applications must synchronize concurrent fork/exec with creation. SO_NOSIGPIPE prevents packet sends from terminating the host process. Native SDK/runtime validation remains pending; tests/native/utun.sh requires explicit privileged opt-in and an unused name. Do not run on a production-sensitive machine.

On Windows, the explicit unsafe `createWintunPacketDevice(dllPath, name, ringCapacity)` entry point loads a caller-trusted absolute Wintun DLL with restricted dependency search (DLL directory and System32), creates its adapter and starts a session. The DLL/ABI and dependencies must be trusted and protected against replacement; no signature verification is performed by this crate. Capacity must be a power of two from 128KiB to 64MiB. Native creation can install/update the driver and rename a conflicting adapter; cleanup removes the created adapter but cannot promise successful removal or undo driver installation/renames. No global driver deletion, elevation, download or logger is requested by this crate. Use a fresh unique name in a disposable Windows test environment. Ordinary `createPacketDevice` stays Unsupported on Windows so its exclusive-name promise is preserved.

Windows I/O uses the same `packetDevice` methods, with native maximum 65535 bytes. Receive copies the packet and releases its ring storage on every success/error path; oversized packets are consumed with an error. Empty ring and full send ring map to WouldBlock, retaining the native error as its source. Send validates the IP-version/EtherType match; it does not perform full IP checksum/length validation. Successful send means queued submission, not network delivery. Session ends before adapter closes, and DLL stays loaded until both finish. Tests/native/wintun.ps1 requires explicit trusted DLL and driver-change opt-in. Native execution is pending.

Wintun DLL loading itself can initiate native legacy-device cleanup. Its creation effects can remain even if a later session start fails. Treat the entire explicit Windows call as a system-changing operation.

`packetDevice::waitReadable(timeout)` adds a blocking worker-thread wait before `tryReceive`. It uses poll on Linux/macOS and Wintun's borrowed session read event on Windows; it never closes that event or consumes a packet. Returns true for a readiness hint, false for timeout, or an error for native failure/hangup. Always handle WouldBlock after a hint. Positive timeouts round up to milliseconds and must be at most i32::MAX milliseconds. Interrupted Unix waits retain the original deadline. Scheduling and system sleep can extend wall time; this is not hard cancellation, an async runtime adapter or a GUI message-pumping wait.

## Queue-discipline inventory

Feature `queueInfo` adds `system::queues::listQueueDisciplines(timeout, maxRecords)` on Linux. It reads qdisc identities from the caller's current network namespace without configuration, probes or elevation. Rows preserve interface index, raw native family/handle/parent/info, optional kind and unmodeled attribute IDs. Handle/parent are native identifiers, not persistent lifetime handles. Kind-specific options/statistics are deliberately unparsed: a record cannot establish effective bandwidth, latency, ownership, process policy or complete shaping configuration. Classes/filters/actions/offload state are outside this query. Missing kind stays absent; unknown kinds are preserved. IDs exclude native NLA flag bits.

Bounds:positive checked deadline,1..=16384 output rows,1MiB datagram/16MiB aggregate native dump,128byte kind text/256unmodeled attributes per row. Truncation means incomplete snapshot, not absence. Queries can race with configuration/interface churn. Native dump interruptions/errors fail the query. Windows/macOS currently return Unsupported; Windows qWAVE is socket-flow QoS and is not represented as a global Linux-like qdisc inventory. `cargo run --features queueInfo --example queues` prints counts only.

## Linux token-bucket shaping

Feature `queueControl` exports `control::queues::{tbfRequest, createTokenBucket, removeTokenBucket}`. Requests use explicit current-namespace interface index, nonzero major-only handle, rateBytesPerSecond (1..=1e12), positive burstBytes and backlogBytes >= burstBytes. Creation uses CREATE|EXCL without REPLACE, refusing explicit nonzero root policies; it may replace implicit handle-zero defaults. Requires native privilege and kernel TBF support. Ethernet link-layer accounting is selected; no peak rate, overhead/ATM adjustment, ingress shaping or per-process quota is implemented. Successful ACK is configuration acceptance, not measured effective throughput.

Policy persists after process exit. Remove explicitly while you control the interface lifecycle; removal matches index/handle/kind but is not a retained lifetime token and cannot protect against privileged replacement/reuse. No automatic Drop deletion, stale-tree rollback, elevation or retry. Calls share existing checked native ACK/deadline handling; failures may follow a submitted/applied change and retain networkChangeError details. Windows/macOS return Unsupported.

The ignored tests/shaping.rs isolatedShaping gate requires a fresh mapped-user/network namespace and explicit proof/original-namespace environment markers. It creates/deletes a dedicated veth pair, verifies TBF identity, rejects a conflicting root request and removes TBF. A timed 64-frame Ethernet exchange checks broad rate-delay bounds at32768bytes/second; this is not hardware/offload calibration, exact burst accuracy or crash recovery proof. Never enable this gate directly in the host namespace.

Windows `queueControl` exports `shapeWindowsUdp(&connectedUdpSocket, rateBitsPerSecond)`. This is application-socket outgoing IP rate shaping, including headers, not Linux-like interface shaping or other processes' traffic. Rate1..=8e12bits/second;best-effort nonadaptive qWAVE ShapeOnly. Retains socket borrow and private QoS handle;do not reconnect/change destination while active. Native service/policy/availability errors propagate;no pacing fallback,elevation or explicit service-control call. Native APIs may involve the OS service and block.

Call `finish()` to observe cleanup failure;successful close removes the owned handle's flows. Failed finish retains the handle for a later attempt;Drop makes a best-effort cleanup attempt and cannot report failure. Setup errors carry `windowsShapingError` nativeCode/cleanupCode;cleanup failure leaves uncertainty even if Drop later retries. No hard deadline or measured rate guarantee. Windows source/tests link here;native qWAVE execution remains pending. `tests/native/qos.ps1 -AllowLocalFlow` checks a local UDP lifecycle;localhost may be unsupported by the native provider,which is a failed gate,not a reason to silently skip or enable services. This gate does not measure rate accuracy.

macOS shaping remains unimplemented. `sh tests/native/shaping.sh` is a read-only preflight for a native Mac: it reports OS/architecture, fixed-path tool availability and whether the installed public SDK exposes required dummynet declarations. It compiles only, without defining private macros. It does not invoke pfctl/dnctl, read rules/endpoints, configure pipes or claim enforcement. Exit2 means wrong OS,3 missing SDK tool,4 unavailable declarations;other tool errors propagate. Save its output for native adapter planning. Availability does not prove stable ABI, privileges, traffic selection or rate accuracy.

Windows `shapeWindowsTcp(&connectedTcpStream, rateBitsPerSecond)` now shares the same qWAVE setup/cleanup path with UDP. Both return `windowsSocketShaper`; the original `windowsUdpShaper` name remains a type alias for compatibility. The guard retains an actual borrowed socket, does not own/close the stream and must be explicitly finished to observe cleanup failures. TCP retransmissions and IP headers are native accounting, not application payload bytes. Native QoS script now includes separate UDP and TCP lifecycle gates; neither has executed here. This adds socket coverage, not process-wide policy or measured Windows rate accuracy.

The Windows QoS native script first runs native-field and fault-injected cleanup checks: failed close retains its handle and error, a successful retry clears it, and repeated finish/Drop does not close again. These tests compile here but await execution on Windows; they do not simulate every setup/service/driver failure.

## Linux endpoint quotas

With `firewall`, `endpointBlocker::replaceQuotas(&[endpointQuota])` replaces that controller's entire policy with independent outbound exact-IP/protocol/port packet-byte budgets. Max256unique selectors;positive budget<=i64::MAX;ports1..65535. Validation leaves existing policy intact. Successful replacement resets every anonymous quota; switching back to block rules removes quotas. Empty replacement clears this controller's rules. Linux only;Windows/macOS return Unsupported.

This counts native packet lengths across processes in the creating network namespace, not delivered payload or billing bytes. Matching dropped attempts also count. Exact-threshold behavior is native/kernel-dependent: this host allowed two100byte IPv4 UDP payloads at a256byte budget (128nativebytes each),then blocked subsequent traffic. Retransmissions,offloads and fragmentation need broader qualification. No per-process/monthly/history/reboot persistence or shared multi-endpoint budget is claimed.

Controller close/process loss/native batch failure releases the owned transient policy: fail open. Privileged actors can alter native rules. Validation errors preserve policy;native failures close the controller. Native isolated test checks IPv4/IPv6 UDP boundaries,blocked retries,unrelated destination-port isolation,invalid-input preservation,replacement reset and Drop cleanup. The isolated proof also kills and reaps a quota-owning child and verifies traffic resumes. Established IPv4/IPv6 TCP payload blocking and retransmission recovery after cleanup also pass. Exact TCP budget accounting,concurrency and native batch-failure quota cases remain pending. Test requires explicit fresh mapped-user/network namespace markers;never run it in the host namespace.

## Windows application-scoped endpoint rules

With `firewall`, `resolveWindowsApplication(absolutePath)` returns an owned opaque native WFP application ID. `endpointBlocker::replaceForWindowsApplication(&identity, &subnetRules)` adds an ALE_APP_ID condition alongside the existing address/port/protocol conditions and replaces only this controller's filters transactionally. It does not block every destination for an application. Identity is native path-derived metadata,not executable contents/signature/PID lifetime;updates,reparse paths,shared hosting,packaged apps and privileged changes need separate qualification. Debug excludes path bytes. Path and returned native data are bounded;native memory is freed with FwpmFreeMemory0. No automatic file hashing/canonicalization or approval.

Existing native privilege/non-impersonation/ALE/reauthorization/dynamic-session failure and cleanup limits apply. New filters are not persistent,global allow rules or guaranteed existing-connection termination. Native Windows tests compile here;they have not run. `tests/native/application.ps1 -AllowLocalFilter` checks current-executable identity,one ephemeral loopback TCP endpoint blocked and restored after clear. This is a privileged test. Different-executable isolation,IPv6,native failures,existing flows and file replacement remain pending.

Linux `endpointBlocker::replaceForLinuxSocketUid(nativeUid, &subnetRules)` narrows all replacement rules with nftables originating-socket UID metadata. It is not a PID/executable/signature identity or necessarily the sender task's current UID. Inherited/passed sockets may retain another owner. UID meaning follows native user/network-namespace mapping;u32::MAX is rejected. Rule validation precedes native changes;owned-table replacement,fail-open cleanup and no-global-allow semantics remain unchanged. It replaces the entire controller policy;it does not combine with previous quota/application scopes.

Native isolated proof in a mapped user/network namespace passed nonmatching UID1 allow,matching UID0 block and explicit empty-rule restoration. It does not establish behavior for all UID maps,credential transitions,socket passing,IPv6 UID selectors or concurrent policy replacement. Windows application-path identity and Linux socket UID remain separate native scopes.

## Discovering compiled control support

`capabilities::getCompiledCapability(controlOperation)` is dependency-free build metadata for endpoint blocks/quotas,socket-UID/application-path blocks,interface token buckets,socket-flow shaping and packet devices. Status distinguishes featureDisabled,notImplemented and compiled;nativeScope distinguishes each provider's actual selector/coverage model. Scope describes the target's implementation even when its feature is disabled;unimplemented target scopes are unavailable.

This does not open devices,load DLLs,start services,request approval or prove runtime readiness. `compiled` still requires native privileges/services/drivers/ABI and real operation error handling. Windows packet-device support needs the explicit trusted-Wintun entry point;it does not imply createPacketDevice exclusive-name support. This control query covers the listed controls; separate inspection/protocol discovery is described below. Hosts must not treat this metadata as permission,security policy or a runtime probe.

## MQTT clients

Feature `mqtt` exposes `protocols::mqtt::{rumqttc, createMqttClient}` for MQTT 3.1.1. Supply native `MqttOptions`, queue capacity (1..=1024), packet limit (2..=1MiB) and inflight limit (1..=1024). Construction returns an AsyncClient and caller-driven EventLoop without connecting or spawning tasks. The feature alone supplies plaintext TCP; choose `mqttTls` and `createMqttTlsClient` with an explicit Rustls client configuration for encrypted transport. The broker host is the TLS server identity. Existing `protocols::tls::createTlsConfig` supplies system verification; custom trust is the caller's responsibility. The TLS constructor forces TLS without plaintext fallback.

Continuously poll the event loop on a caller-owned runtime. Native queue admission is not delivery: QoS0 has no broker acknowledgment; QoS1 requires an Incoming PubAck event. Awaited enqueue and event-loop polling must run independently to avoid blocking on a full queue. The queue bounds request count, not aggregate payload allocation. Apply application payload bounds before allocating requests. Native options/events may contain credentials, topics and payloads; avoid logging their Debug output.

The caller owns deadlines, reconnect policy and cancellation by stopping/dropping its loop; construction is not a complete managed messaging service. Local fixtures verify CONNECT/CONNACK, QoS0 publish, QoS1 acknowledgment and trusted/untrusted TLS. Additional local fixtures verify QoS0 subscription acknowledgment/message delivery, caller-driven reconnect after a clean-session peer exit, and dropping a connection after a caller deadline while CONNACK is withheld. These do not prove durable session recovery or rollback of admitted messages. QoS2, broader MQTT5 behavior, persistent-session recovery and Windows/macOS runtime qualification remain pending.

MQTT packet bounds retain native codec semantics: incoming `maxPacketBytes` limits the MQTT remaining length, excluding the fixed header (up to five additional bytes). It is not a hard total-memory cap. Local wire fixtures verify an invalid packet type returns a native deserialization error and a declared65byte remaining length is rejected against a64byte limit before any body arrives. These two cases are not exhaustive parser fuzzing.


MQTT5 uses `createMqtt5Client` and, with `mqttTls`, `createMqtt5TlsClient`, with native `rumqttc::v5::MqttOptions`. Queue/host/client/keepalive/inflight validation is shared with the MQTT3 constructor. `maxIncomingBytes` replaces the native CONNECT maximum-packet-size property; `inflight` replaces receive-maximum and the outgoing inflight upper limit. Other native properties remain caller-selected. Outgoing packet size follows broker negotiation rather than a constructor-provided outgoing limit. MQTT3 and MQTT5 native event/property types stay distinct. Caller polling, privacy, queue-memory and cancellation responsibilities apply equally.

Private MQTT5 fixtures verify protocol-level5 CONNECT, advertised limits, CONNACK and QoS0 publish, plus trusted/untrusted TLS. They do not establish every MQTT5 property, enhanced authentication, persistent sessions, subscription behavior or QoS2 delivery. No hidden broker, runtime or retry task is created.

## Process inventory

Feature `processInfo` adds `system::processes::listProcesses(timeout, maxRecords)` for bounded numeric PID candidates: Linux verified procfs, Windows K32EnumProcesses and macOS libproc. Bounds are a positive cooperative deadline and1..=16384 output records. PID0 is omitted; returned candidates are sorted and deduplicated. A native full buffer or scan/output bound sets `truncated`; visibility restrictions and process churn can still hide processes even when false. Linux scans at most65536 directory entries. This reads no target image, command line, environment or socket payload and opens no target process handles.

Candidates can exit or be reused immediately. Use `openProcess` to obtain current native lifetime evidence; a later handle cannot prove identity at the earlier snapshot time. PID lists do not establish socket ownership, events or complete global history. Synchronous native/filesystem work can exceed the deadline; late results are rejected. Snapshot Debug contains numeric PIDs, so apply the host's privacy policy before logging.

macOS uses libproc declarations available in the SDK but labeled private and subject to change by Apple. Native macOS ABI/runtime qualification remains required. Windows/macOS sources compile here; runtime verification is pending. Run `sh tests/native/process-list.sh` on Linux/macOS or `tests/native/process-list.ps1` on Windows after fetching locked dependencies. The gate is read-only and requires no administrator approval; it expects at least two visible processes and fewer than16384 to check truncation and caller visibility.


## Process-scoped socket snapshots

Feature `processSockets` enables `processInfo` and `socketInfo`, adding `system::sockets::listProcessSockets(&processHandle, family, protocol, timeout, maxRecords)`. Retain a handle from `openProcess`; the query checks that process is live before and after acquisition. It returns the handle's identity alongside a socket snapshot. Positive deadline and1..=16384 output bounds apply. Permission/native failures remain errors; process exit rejects the result. These checkpoints cannot pin descriptors, prevent exec/socket transfer or prove exclusive/historical ownership.

Linux joins one current-network-namespace INET_DIAG table with the process's procfs socket inodes and compares descriptor/inode lists before/after, rejecting detected churn. It does not enter the target's network namespace: sockets elsewhere may be absent. Windows filters native table PID associations, preserving their evidence basis; it does not enumerate descriptors. macOS reads libproc descriptor details and compares descriptor-number lists before/after. Unsupported descriptor decoding increments `unclassifiedDescriptors`; permission/race errors fail the query. This count is only the examined prefix when truncated. Descriptor reuse without changed numbers can escape macOS's comparison.

Each provider scans at most16384 socket descriptors/table rows before output filtering, with underlying existing byte/scan limits and cooperative deadline. Native incompleteness remains `truncated` even if few requested-process rows survive. Missing rows do not establish no traffic; these are snapshots without byte counters, events or connection history. Linux/macOS preserve descriptor association evidence; Windows preserves table PID evidence. `unclassifiedDescriptors` is absent for table-join providers. Snapshot Debug contains endpoints/PIDs and should not enter ordinary logs.

The process-list native scripts now also run controlled loopback TCP/UDP endpoint checks for both IP families and output truncation. These bind local sockets without sending application payload or changing configuration; no elevation is requested. Linux passed; Windows/macOS execution and Apple SDK/ABI qualification remain pending.


## SMTP transport

Feature `smtp` exposes `protocols::smtp::{lettre, createSmtpClient}` using pinned Lettre0.11.23, Rustls and platform verification. Pass a host, nonzero port, positive native operation timeout, native `Tls::Wrapper(parameters)` for implicit TLS or `Tls::Required(parameters)` for mandatory STARTTLS, and optional native credentials. Plaintext and opportunistic modes are rejected even without credentials. TLS parameter domain must exactly match the connection host. `TlsParameters::new_rustls(host.to_owned())` selects normal system verification; caller-built parameters can change trust and even disable checks through native dangerous options, so their security is the caller's responsibility.

Construction sends no mail or connection request. The returned native async transport runs on the caller's Tokio runtime. Use native `AsyncTransport`/envelope/message APIs for explicit submission; this integration does not enable the message-builder feature, pooling, automatic retries or sendmail. Cargo feature unification can enable additional native Lettre features in a consuming application, including pooling, so audit the final application's feature tree. No background delivery service is supplied.

The timeout applies to native operations, not total transaction duration or hard cancellation. Wrap explicit operations in a caller deadline as needed. A timeout/drop after DATA or final submission may leave delivery uncertain; do not blindly retry and duplicate mail. Bound message/recipient allocation in the application. Avoid logging credentials, envelopes, contents or native Debug output. This is SMTP submission, not IMAP retrieval, a mail server or delivery-history storage.

Private local fixtures verify constructor validation/no-runtime construction, trusted/untrusted implicit TLS, NOOP/QUIT, and failure before AUTH when mandatory STARTTLS is absent even if AUTH is advertised. They send no external email or external traffic. STARTTLS and local authenticated submission are verified below; broader retry cases and native Windows/macOS execution remain pending. Windows test source compilation is checked separately; macOS crypto/SDK build limits remain.

SMTP additional verification: a local fixture now upgrades with mandatory STARTTLS, repeats EHLO inside TLS, authenticates only after encryption, submits envelope/DATA and checks final acceptance/QUIT. A second scenario receives the full message but withholds its final acknowledgment: the caller deadline expires and the connection closes. Timeout therefore does not establish that a message was unsent. No external mail is delivered; the loopback server discards the fixture.

Run tests/native/smtp.sh on Linux/macOS or tests/native/smtp.ps1 on Windows for these loopback-only checks. No administrator privileges or real credentials are used. Native DATA encoding appends a CRLF before its terminator. Windows fixture sources compile here; native Windows/macOS execution and broader retry/delivery cases remain pending.

## Discovering inspection and protocol entry points

The dependency-free capabilities module now also exports getCompiledInspection(inspectionOperation) and getCompiledProtocol(protocolOperation). They use the same featureDisabled/notImplemented/compiled statuses as control discovery. Inspection entries cover process inventory, process-scoped sockets, global socket tables, descriptor queries, route lookup, policy rules, next-hop objects, queue disciplines, counters and interface kinds. Protocol entries cover TCP/UDP, ICMP echo probes, async transport, local IPC, TLS, HTTP, WebSocket, QUIC/HTTP3, explicit DNS variants, MQTT3/MQTT5/TLS, SMTP and IMAP.

These calls report this crate's compiled features and implemented target adapters, not native permission, installation, connectivity or tested readiness. Feature-disabled takes precedence over missing target implementation. Protocol target qualification currently covers Linux, Windows and macOS; compiled does not claim every protocol feature/property. No trust store, runtime, DLL, socket or service is opened by discovery.

Important distinctions remain: macOS processSockets can be compiled while global socketTables is notImplemented; Linux-only policyRules/nextHopObjects/queueDisciplines stay unavailable on Windows/macOS. MQTT5 shares the mqtt feature; encrypted constructors require mqttTls. SMTP requires its own feature and applies its documented TLS contract. Query/provider results and operation errors remain authoritative. Compile-time feature guards are still required around calls to optional APIs; a runtime metadata branch cannot make an absent Rust module compile.

This catalog currently covers the named operations, not every crate function. Existing getCompiledCapability/controlOperation and native scopes remain compatible.

## ICMP diagnostics

Optional feature icmp adds diagnostics::icmp::probeIcmp(targetIp, timeout), a single caller-runtime async probe using pinned Surge Ping 0.9.1. It emits one ICMP echo request with 32 zero payload bytes, without DNS, retries, subprocesses, settings changes or automatic elevation. Positive representable deadlines and explicit unicast numeric targets are required. Unspecified, multicast, IPv4 limited-broadcast, IPv4-mapped IPv6 and unscoped IPv6 link-local addresses are rejected. Directed-broadcast classification is not inferred from local topology.

The report retains target, total elapsed and a response result. Response fields retain source, numeric ICMP type/code, native roundTrip and echoReply. ICMP errors can be valid responses with echoReply=false; receiving one is not echo success. Native socket errors preserve their I/O error; native timeout maps to TimedOut and other library errors remain sources. Input validation fails before socket creation. Round-trip timing includes async scheduling and is not precise wire latency or authenticated health.

The library first attempts native datagram ICMP sockets and can fall back to raw sockets under existing privileges. Windows/macOS permission and socket behavior remain native; this crate changes no capabilities, groups or sysctls. A native receive task starts for the explicit operation. Client drop requests task abortion; cleanup completes when the runtime schedules cancellation. Dropping the caller future cannot retract emitted packets. Whole-probe deadlines include the asynchronous send/wait but cannot preempt synchronous native setup or a stalled runtime. No packet payload is returned; report Debug and dependency debug tracing can expose target/network metadata.

Linux loopback IPv4/IPv6 echo and owned-socket cleanup passed, alongside invalid-input and ICMP-error classification fixtures. Windows test sources and macOS library sources compile; native execution and cancellation/timeout under loss, privilege failures and wider raw-socket coverage remain pending. Run the prepared native scripts only with explicit loopback opt-in. The compiled protocol catalog includes `icmpProbe`; it does not probe native permissions or reachability.

## Bounded byte-stream framing

Optional feature framing exports protocols::framing::newFramedStream(transport, maxFrameBytes) and framedStream. Wrap an already connected Tokio-compatible async byte stream. The wire format is exactly a four-byte unsigned big-endian payload length followed by that many bytes. Both peers must agree on this format and application schema; no serialization, message type, protocol version, authentication or encryption is implied.

Frame limits are1..=1MiB; empty frames are allowed. readFrame(timeout) validates incoming length before allocating its bounded payload. writeFrame(bytes, timeout) validates the caller's length before writing a header, payload and flush. A flush means local stream acceptance, not peer receipt or application commit. Native buffering and other concurrent connections remain outside this per-frame bound.

Each operation takes exclusive mutable access: this API supports sequential request/response, not concurrent full-duplex I/O or multiplexed subscriptions. A partial read/write, EOF, malformed length, native error, deadline or cancellation after I/O starts invalidates the wrapper. Its transport value is dropped, and later operations return NotConnected; no raw transport is recoverable through this wrapper. Supply an exclusively owned transport for native close-on-failure behavior. Borrowed/shared transport values cannot force other holders to close the underlying resource. Invalid caller limits/deadlines fail without starting I/O; constructor failure drops its consumed transport. An unpolled operation does nothing.

Deadlines require the caller's Tokio timers and are cooperative, with late-result rejection. A deadline detected before taking the transport preserves it because I/O has not begun. Native scheduling/runtime stalls can exceed wall time. Do not retry an ambiguous partial send automatically. Debug exposes only limit/availability; returned bytes still require the application's privacy and allocation policy. Authenticate local peers and authorize actions before exchanging privileged messages; framing supplies neither filesystem permissions nor pipe ACLs.

Fixtures cover split input, empty frames, oversized declarations, truncated bodies, caller cancellation, write backpressure, validation preservation and owned-peer EOF. Linux native Unix sockets and loopback TCP pass. Windows named-pipe fixture sources compile; macOS library sources compile, while integration-test dependencies require the Apple crypto toolchain. Native Windows/macOS execution remains pending. protocols capability discovery includes framedStream; no new dependency is introduced.

## Unix local-client admission

With localIpc on Linux/macOS, acceptLocalUser(&listener, &allowedUserIds, timeout) accepts at most one Unix-stream connection, reads native peer credentials and returns the stream plus the checked localPeer only if its native UID is allowed. It reads no application bytes. Empty lists, more than256 entries, reserved u32::MAX UIDs and invalid deadlines fail before accepting. UID0 is not implicitly trusted. A denied connection is dropped with PermissionDenied; the caller's listener remains usable. There is no hidden rejection loop, grant store or approval prompt.

The UID list must come from trusted host policy, not from a connecting client's claimed identity. Native UID scope follows namespaces/mapping; different host identities can map to shared/overflow IDs. Connection credentials do not establish the current writer of every message after descriptor transfer, executable identity, process lifetime or authority for a privileged action. Apply separate per-action authorization and revocation rules. PID evidence remains optional and is not used for admission.

The application still creates its listener in a protected directory with suitable ownership/permissions. This helper does not bind, chmod, unlink or install an endpoint. Deadlines are cooperative; synchronous credential queries can finish late, and late connections are dropped. Caller cancellation cannot retract a kernel-observed connection. The compiled localUserAdmission capability is separate from localIpc: Windows currently reports notImplemented because its existing named-pipe PID evidence is not a verified user token.

Linux native tests verify denial/peer close, explicit UID allow, invalid policy/deadline, timeout/cancellation and later listener reuse. macOS library sources and Windows existing local-client test sources compile; macOS native execution and Windows token-based admission remain pending. Run tests/native/admission.sh on Linux/macOS for the prepared ordinary-user fixture; it uses a private temporary directory and no elevation.

## Owned TCP connection information

Optional tcpInfo exports system::tcp::getTcpInfo(&tcpStream, timeout). It reads the caller-retained std TCP stream without sending data, scanning other processes, enabling EStats collection or changing socket options. A positive representable cooperative deadline is required; synchronous native work can return late, and late results are rejected. Other threads and the remote peer can still change connection state.

The result includes an explicit tcpInfoBasis, raw nativeState, native estimated/smoothed roundTrip and optional sentBytes/receivedBytes/retransmittedBytes counters. Each present counter carries its native bitWidth. Missing fields in an older native prefix stay None; reported zero stays Some(0). Do not combine providers as one billing/payload/wire accounting basis. Linux exposes TCP_INFO tcpi_bytes_sent/received/retrans when present; Windows exposes TCP_INFO_v0 BytesOut/BytesIn/BytesRetrans, with retransmission count widened from its native32bit value; macOS exposes public TCP_CONNECTION_INFO txbytes/rxbytes/txretransmitbytes. Keep provider, stream lifetime, resets and wraparound explicit when deriving deltas.

RTT uses Linux microseconds, Windows microseconds and macOS milliseconds. Native zero can mean no meaningful estimate; it is not proof of zero network latency. No throughput, process-wide traffic, UDP statistics, packet history, exclusive ownership or remote application health is inferred.

Linux uses a bounded512byte UAPI buffer and validates field presence. Windows uses socket-local SIO_TCP_INFO v0, requiring Windows10 version1703/Server2016 or later; native unsupported/errors remain errors without fallback to enabling collection. The output is decoded as bytes so a native BOOLEAN is never assumed to be a valid Rust bool. macOS uses the public C byte offsets, avoiding the cached libc mirror's expanded bitfield layout; its SDK ABI gate must pass before native qualification. Native counters are read-only connection evidence, not a replacement for privileged global traffic collection.

Linux native C-layout checks and controlled4096byte IPv4/IPv6 TCP transfer/delta checks passed, with metadata reads leaving both directions usable. Windows/macOS sources compile; native execution and the macOS SDK layout check remain pending. Prepared tcp-info native scripts run the layout gate before the controlled loopback fixture. No elevation is requested. Compiled inspection discovery includes tcpStreamInfo.

## TCP table measurements

Optional tcpConnections enables tcpInfo/socketInfo and adds system::tcp::listTcpConnections(family, timeout, maxRecords). On Linux it requests INET_DIAG_INFO in the current network namespace and returns socket identity/endpoint metadata plus optional tcpStreamInfo in each native dump row. Missing attributes stay None, including states where native TCP information is unavailable. Duplicate, malformed or oversized info attributes fail the query rather than supplying ambiguous measurements.

The existing socket-dump deadlines, kernel reply identity checks, interruption/error handling,1MiB datagram/16MiB aggregate bounds and1..=16384 output limits remain. TCP info attributes are bounded to4096 bytes before translation. Truncation means incomplete output. No process scan, network-namespace switch, packet capture, settings change, active connection or application payload is supplied by this query.

Counters retain the Linux TCP_INFO basis described above. Socket cookies/inodes are native observation identities, not permanent identifiers or proof of current/exclusive process ownership. A table row and its info come from one dump response, but native fields can still be sampled as connection state changes. Use explicit process/lifetime evidence for attribution; these rows themselves have no PID association.

Linux controlled IPv4/IPv6 checks track the same nonzero socket cookie across a4096byte transfer and observe the sent counter increase; query bounds and native output truncation pass. Existing metadata-only socket queries remain compatible. Windows/macOS return Unsupported for this global table-measurement query; their owned-stream getTcpInfo API remains separate. Source/native feature differences are exposed through inspectionOperation::tcpConnectionInfo.

## Process-associated TCP measurements

Feature processTcpInfo combines tcpConnections/processSockets and adds system::tcp::listProcessTcpConnections(&processHandle, family, timeout, maxRecords). Linux returns the retained process identity plus measured TCP socket rows associated through native descriptor inodes. It checks process liveness before/after and compares descriptor/inode snapshots around acquisition, returning Interrupted when detected descriptors change. Exit, permission and native failures remain errors.

The Linux provider still reads the caller's current network namespace; it does not enter the target's namespace or scan arbitrary namespaces. Descriptor scans and native table acquisition each retain their existing bounded/partial semantics, including global-table truncation even if few matching rows remain. Output is1..=16384 records under a positive cooperative deadline. Native measurement basis, cookie/inode identity, missing counters and widths remain unchanged. The result supplies nativeDescriptorInodeMatch association evidence; it does not silently promote that to exclusive ownership.

A process can inherit, share, pass or close a socket, and undetected ABA descriptor changes remain possible. Socket-lifetime byte counters can include traffic from before this process held it or bytes sent by another holder. These are process-associated measurements, not exact per-process causal accounting; do not add shared sockets across processes as if every total were independent. Per-query process identity does not pin descriptors or prove the same mapping in earlier samples.

Linux checks verify current-process IPv4/IPv6 counter changes, stable cookies, retained identity, explicit association basis, exclusion of a controlled child listener, child-query visibility, output truncation, exit denial and detected descriptor churn. Existing process socket snapshots pass after sharing their acquisition guard. Windows/macOS source checks pass, but this measurement backend returns Unsupported there; owned-stream TCP info and process socket inspection remain separate. Compiled discovery includes processTcpConnectionInfo. Run tests/native/process-tcp.sh on Linux for the ordinary-user controlled fixture.


### Concurrent framed streams

Optional `framingDuplex` adds `protocols::framing::createDuplexFraming(transport, maxFrameBytes)`. It returns the native Tokio Util `Framed` codec using the same four-byte big-endian wire format and initial 1..=1 MiB payload limit. Import the re-exported `Bytes`, `SinkExt` and `StreamExt`; use `.split()` for independent sending and receiving. No runtime, task, connection or timer starts in the constructor. The caller supplies deadlines and handles errors.

This buffered API has different cancellation behavior from `framedStream`: cancelling a receive retains a partial frame for a later receive; cancelling a send may leave bytes buffered or already delivered. Do not resend automatically. To flush a pending send without an item type ambiguity, use `SinkExt::<Bytes>::flush(&mut stream).await`. Drop both split halves to release an exclusively owned transport. Native codec/buffer access permits changing the initial limits; backpressure is not an aggregate application-memory bound. Do not log native debug output or buffers containing private messages. Concurrent framing supplies no request identifiers, multiplexing, peer authentication or action authorization.

Run `tests/native/framing.sh` on Linux/macOS or `tests/native/framing.ps1` on Windows for local fixtures. Windows/macOS source checks do not establish native execution.


### Windows pipe server permissions

With `localIpc`, Windows exports `protocols::local::createWindowsLocalServer(path, principalSid)`. Supply a trusted, explicit numeric Windows SID and a bounded local `\\.\pipe\name` path. The caller's Tokio runtime must have I/O enabled. Creation uses a protected DACL with one read/write allow entry, non-inheritable handle, remote-client rejection, first-instance refusal and a maximum of one instance. No default or inherited pipe permissions are used. Native parsing validates the SID; errors remain native errors. The returned native server still needs a connection deadline and bounded authenticated application protocol.

Choose an individual account or logon SID when policy requires that scope. A group or well-known SID grants every matching token access; the function does not determine whether a caller-supplied SID is suitably narrow. An admitted user can still run untrusted software. Read/write permissions include the native pipe-instance access bit; the one-instance limit and collision refusal prevent this helper from joining an existing pipe name, but do not establish server identity for clients or prevent name replacement after all handles close. The object owner and administrators retain native security-control powers. This is kernel access control, not administrator approval, per-request token inspection, executable verification or action authorization. Keep privileged operations separately authorized.

Run `tests/native/admission.ps1` under an ordinary Windows account. It supplies the current SID to an explicitly ignored fixture covering successful access, NULL-SID denial, malformed native SID refusal, duplicate creation and handle-release/recreation. The fixture is source-checked here; native Windows enforcement remains unverified until that gate runs.


### IMAP over TLS

Optional `imap` exports `protocols::imap::connectImapTls(address, serverName, config, timeout)` and the native `async_imap` API. This connects to an explicit numeric address, verifies TLS using the supplied Rustls policy, and returns an unauthenticated client. Reuse `protocols::tls::createTlsConfig()` for system verification. There is no plaintext fallback, target DNS lookup, login, command, retry or background runtime. The positive cooperative deadline covers TCP/TLS setup only.

Read and validate the server greeting before authenticating; the native API supports LOGIN/SASL, mailbox operations and extensions. Apply separate command deadlines and response/workload limits. Native parser buffering can reach 512 MiB per response and application-held responses add further memory; this integration does not provide a small memory cap. Native trace logging can include credentials and mail content, and native errors/responses may expose private data. Keep those out of logs. Cancelling a command does not undo its remote effect; after interrupted command exchanges, discard the connection instead of assuming the protocol can safely resume. For graceful closure use native logout/TLS shutdown as appropriate; simply dropping the transport may produce TLS unexpected-EOF at the peer.

The convenience connector supports implicit TLS. STARTTLS negotiation and additional native extensions remain caller-managed and unqualified here; do not authenticate over a plaintext native client. Run `sh tests/native/imap.sh` or `tests/native/imap.ps1` for local TLS fixtures using disposable fixture credentials and certificates. No real email account is contacted.

`getCompiledProtocol(protocolOperation::windowsLocalServer)` reports this Windows-only server constructor separately from Unix `localUserAdmission`. A compiled entry point does not certify runtime access, narrow SID policy or action authorization.

`getCompiledProtocol(protocolOperation::icmpProbe)` reports build availability without creating a socket or sending a packet. Native ICMP permissions, datagram/raw fallback and runtime reachability remain separate from this status.

The `transportAsync` module also exports `bindTcp(address, timeout)` for numeric listener setup. It returns the native Tokio listener, preserves native bind/listen errors and applies the existing positive cooperative setup deadline with late-result rejection. No task or accept loop starts; callers own interface exposure, `acceptTcp` deadlines and peer authorization. Binding may block synchronously beyond the requested wall time.

`protocols::tls::upgradeTls(transport, serverName, config, timeout)` performs a client TLS handshake over an already-connected owned Tokio-compatible byte stream. The existing numeric `connectTls` now shares this handshake implementation while retaining its full TCP-plus-TLS deadline. For STARTTLS, the caller must first negotiate and validate the protocol response, preserve unread bytes by passing the full buffered transport, and authenticate only after TLS succeeds. This function supplies neither STARTTLS negotiation nor downgrade detection for that preceding exchange. Errors and cancellation drop the transport value without returning a plaintext fallback; external shared handles may remain open. The deadline is cooperative and applies only to the upgrade handshake.

IMAP STARTTLS handoff is not qualified by the current integration. In pinned async-imap 0.12.0, `Client::into_inner()` returns the underlying transport without the parser read-ahead buffer. Do not assume it preserves unread bytes or that `upgradeTls` repairs bytes already discarded by another layer. The tested convenience connector remains implicit TLS; a future STARTTLS connector needs explicit greeting/upgrade validation, buffer-handoff proof, post-upgrade capability refresh and failure/cancellation fixtures.

`acceptTls(transport, config, timeout)` also accepts any owned Tokio-compatible async byte stream, including a full buffered transport or local socket. TCP callers keep the same API. It starts no listener and shares the existing cooperative handshake deadline; timeout/cancellation drops the transport value. Configure server certificates, optional client-certificate requirements and ALPN explicitly. TLS peer identity remains distinct from application action authorization.


### Async OS hostname resolution

With `transportAsync`, `system::dns::resolveHostAsync(host, port, timeout, maxAddresses)` returns `hostResolution { addresses, truncated }`. It uses the OS resolver through the caller's Tokio runtime, preserves native address order and duplicates, and does not connect to returned endpoints. Host input is limited to 255 bytes without NUL; output accepts1..=16384 addresses. Port zero remains valid native address data. This is separate from explicit-server DNS/DoH/DoT clients and configured DNS inventory.

The positive cooperative deadline bounds waiting and rejects late completion. An OS lookup running on Tokio's blocking pool may continue after timeout/cancellation; no hard native cancellation or total memory bound is promised. The resolver may allocate its full result before a bounded prefix is returned. Avoid spawning unbounded simultaneous lookups, and apply a separate deadline to subsequent connections. Native resolver failures retain their I/O errors; configured name services may perform network requests. The existing blocking `resolveHost` remains unchanged.


### SSH with an exact trusted host key

Optional `ssh` exports `protocols::ssh::connectSsh(address, trustedKey, timeout)` and the native `russh` API. Supply a numeric TCP endpoint and a trusted native `PublicKey` obtained through your application's explicit trust policy. The connector checks key material (comments are not identity), rejects host certificates and all server-initiated channel opens, and returns an unauthenticated `sshConnection`. It performs no login, shell execution, agent/key-file access, known_hosts update, DNS lookup, forwarding request, reconnect or retry. A mismatched key fails setup before authentication.

The caller's Tokio runtime must have I/O and timers enabled. A positive cooperative deadline covers TCP, identification and key exchange. `sshConnection.handle` retains native authentication/channel APIs; keep the connection owner alive while using them and give subsequent actions separate deadlines/output limits. Default Russh flow-control buffers are not a total application memory bound. Native APIs can issue remote commands and change remote state; the connector does not authorize those actions. Never log credentials, key material, authentication banners, command output or native trace data automatically.

An owned duplicate TCP control handle calls shutdown in both directions when setup is cancelled/fails or the connection is dropped. `connection.close()` requests the same shutdown and returns its native result. This prevents a stalled key-exchange socket from remaining usable merely because Russh spawned its session task. It does not prove every native task has already been joined. For observed task completion, close and await `&mut connection.handle` with a separate deadline. Dropping channels does not replace dropping/closing their owning connection. Cleanup in Drop is best effort; use explicit close if the result matters.

Initial fixtures cover exact/changed keys, no automatic authentication, fixture-only explicit authentication, rejection of an unsolicited agent channel, and stalled-key-exchange timeout/cancellation. SFTP, host certificates, known_hosts integration, forwarding, server hosting and wider interoperability are separate unfinished work. Native Windows/macOS qualification remains required.


### SFTP on an owned SSH connection

Optional `sftp` exports `protocols::sftp::startSftp(connection, timeout)` and native `russh_sftp`. First use `connectSsh` with a trusted host key and explicitly authenticate through its native handle. `startSftp` consumes that connection, opens a session channel, waits for the server's successful `sftp` subsystem acknowledgement, then initializes SFTP. One positive cooperative setup deadline covers all three steps. Denial, malformed responses, failure, timeout and cancellation drop the SSH owner and request socket shutdown. Even invalid input consumes the supplied connection. Setup itself performs no file/directory operations.

The result is `sftpConnection { session, ... }`; its native session exposes file/directory operations and extensions. Keep this owner alive while any files or requests are in use. `close()` shuts down the owning SSH socket and invalidates every channel on it; Drop requests the same shutdown, including when native file objects retain session references. This is not synchronous task joining, guaranteed graceful SFTP closure or rollback of remote writes. Explicitly close native files and finish required writes before closing their owner. A timed-out write may already have changed remote data.

Pinned russh-sftp3.0.1 implements SFTP v3 and native extensions. Its default packet cap is256 KiB, preferred write packet32 KiB, per-file read/write concurrency16, and per-request timeout10 seconds. These are distinct limits: the native outgoing queue is unbounded and collected file/directory results can exceed packet limits. Bound caller concurrency, retained output and operation deadlines separately; for bounded downloads use native file streaming with an explicit byte limit instead of reading arbitrary remote files wholesale. Native session settings can change limits. Do not automatically log paths, file contents, handles or native trace/error data.

Run `sh tests/native/sftp.sh` or `./tests/native/sftp.ps1` for fixture-only transfers. The server exposes a bounded virtual in-memory file, not a host directory. These checks cover binary transfer, explicit file close, missing-path error, subsystem denial, stalled initialization and owner cleanup on cancellation. Server hosting, filesystem confinement, rename/extension interoperability, resource pressure and Windows/macOS native qualification remain separate work.


### Mandatory explicit FTPS setup

Optional `ftps` exports `protocols::ftp::connectFtps(address, serverName, config, timeout)` and native `suppaftp`. Supply a numeric TCP endpoint, explicit TLS identity and trusted Rustls configuration (reuse `createTlsConfig` for system verification). One positive cooperative deadline covers greeting, AUTH TLS, verified TLS handshake, PBSZ0 and PROT Private acknowledgement. TLS or protection refusal fails setup; no plaintext fallback or credentials are returned/sent. The function sends no login, file command, active-mode listen request or DNS lookup, and starts no retry loop.

The returned native client starts in passive mode with the NAT workaround enabled: PASV data IPs use the control peer while retaining the advertised port. Native advanced methods may override that restriction or change transfer protection/mode. After explicit login select `suppaftp::types::FileType::Binary` through `transfer_type` before binary transfers; native default is ASCII. Later command/data operations need independent deadlines, byte limits and completion handling. Setup success is not proof of encrypted transfer interoperability, filesystem authorization or rollback on interrupted writes.

Native setup failure/cancellation drops the owned control transport. Cooperative timers/native verification may return late; OS verifier work can continue separately. SuppaFTP's DEBUG logging includes usernames, and TRACE emits command text including PASS passwords. Keep the `suppaftp` logging target and its child targets at INFO or stricter for real credentials and sensitive paths; disabling only TRACE still exposes usernames. Do not enable its `no-log` feature as a workaround, because that disables unrelated users of the log crate too. Unifinet installs no global logger or filter. Native errors preserve the dependency error, but some native TLS errors contain formatted text rather than the original Rustls error chain.

Run `sh tests/native/ftps.sh` or `./tests/native/ftps.ps1` for disposable loopback setup fixtures. Transfer/data-channel, command-injection, buffered-upgrade and broader server compatibility checks remain required before claiming those behaviors as verified. This feature supports explicit FTPS setup; implicit FTPS and plaintext FTP are not convenience entry points.

The FTPS gate now also verifies a1024-byte binary download and upload over separately negotiated TLS data connections. A PASV response advertises127.0.0.2 while the fixture data listener binds127.0.0.1; successful transfers demonstrate the initial control-peer IP restriction on the tested host. Native `TransferStream::finish()` consumes each226 completion before a subsequent NOOP/QUIT exchange. These are controlled local transfers, not broad server compatibility or proof against every passive-mode/data-certificate failure.

FTPS data-channel hostname rejection is now checked separately from control TLS: a trusted certificate valid for another name fails the data handshake, while the same chain succeeds for its correct name. The server can receive STOR before that handshake fails, so rejection does not prove the remote file was untouched. Discard/close the native client after such a failed transfer unless protocol resynchronization has been independently established; do not retry a write automatically.


### Shared outbound flow decisions

With `firewall`, `control::flows::flowPolicy::new(revision, rules)` builds an immutable snapshot from at most256 existing canonical `subnetBlock` rules. Revision zero is rejected; host-bit, prefix and port validation reuses the native controller's validator. `evaluate(direction, destination, protocol)` returns `flowPolicyResult { revision, decision }`. Direction, destination and protocol are optional native evidence. Known outbound endpoints match destination subnet/port/protocol; the first matching block returns its rule index, otherwise allow. Inbound is outOfScope. Missing evidence, unspecified destination or port zero returns insufficientEvidence, including for an empty policy.

This helper installs nothing, performs no I/O, allocates nothing during evaluation and does not authenticate policy writers or convert decisions into native verdicts. The host must publish/revoke authenticated snapshots, enforce revision ordering, and decide how to handle insufficient evidence or unavailable policy. Keeping an old snapshot does not make it current. IPv4/IPv6 are exact families, mapped IPv6 is not normalized, and these rules have no interface scope. Native per-flow admission does not imply re-evaluation of established flows or equality with Linux packet filtering. macOS endpointBlocker remains Unsupported until its provider/control integration exists.


Run `cargo run --locked --features firewall --example flows` for a self-checking, data-only example of blocked, allowed and missing-evidence decisions. It opens no sockets and installs no rules.

### macOS native flow bridge

Optional `macosFilter` supplies `control::flows::evaluateMacosFlow(policy, flow)` and `macosFlowVerdict(result)` on macOS10.15+ for an existing signed NetworkExtension host. Native NEFilterFlow/NEFilterNewFlowVerdict types are re-exported. The bridge reads direction, socket type/protocol and a bounded numeric legacy NWHostEndpoint; it makes no DNS calls, exports no app token/content and registers/activates no provider. Only TCP stream/UDP datagram combinations and matching native IPv4/IPv6 endpoint families are classified. Named/scoped-text ports/hosts, nil endpoints, unsupported types, unknown direction and oversized metadata stay insufficient evidence.

`macosFlowVerdict` returns a native allow/drop verdict only for definite shared-policy decisions. None requires an explicit host choice (such as appropriate native deferral); never convert it to allow automatically. The host must supply native flow objects, current authenticated policy snapshots, lifecycle/settings/approval and callback verdict delivery. Legacy endpoint availability and thread/callback lifetime still need real SDK/runtime qualification. This is an adapter for a host provider, not installed enforcement; macOS endpointBlocker remains Unsupported. Run `sh tests/native/filter.sh` for Swift/API and Objective-C constant preflight on a real Mac, then qualify actual callbacks separately.

Traffic scope dispatch is explicit: `openScopedObservation(observationScope::linuxCgroup(&scope))` selects the Linux cgroup adapter. Existing `openObservation(&scope)` callers delegate to that same path. `observationScope::system` currently returns `Unsupported` on every OS without opening a collector; cgroup requests on Windows/macOS also remain unsupported. A request never falls back to a wider scope. This additive scope API does not establish Windows/macOS collector support.

`trafficIdentity::processIdOnly { processId }` represents native request-PID evidence without a process start time. It is distinct from `operation { processId, processStart }` and cannot establish a process instance or be merged into PID/start accounting by inventing a start value. Debug output redacts its PID. The Linux decoder still emits only its existing unknown/shared/operation evidence; its legacy accounting conversion rejects PID-only evidence. Callers exhaustively matching this enum must handle the new variant. This model addition does not enable a Windows collector.

`trafficSession::readLosses()` reads provider-tagged cumulative loss counters without iterating traffic records. Linux returns `providerLosses::linuxCgroup` with the existing five counters, leaving snapshot fields unchanged. `providerLosses::windowsEtw` models separate lost-event, lost-log-buffer, lost-real-time-buffer, unsupported-event and decode-failure counts for a future adapter; no Windows collector emits it yet. Never sum fields with different units or compare cumulative counts across collection sessions. Reads are non-atomic, query truncation remains separate, and zero losses do not prove complete coverage.

On Windows with `trafficObserve`, unsafe `decodeWindowsUdpEvent(&nativeWindowsEvent, sampleIndex)` copies metadata from a caller-owned live ETW event into `decodedFlowEvent`. The caller must keep every EVENT_RECORD pointer valid throughout the call, as during its native callback. Supported input is UdpIp provider version 2, IPv4 send/receive opcodes 10/11 and IPv6 opcodes 26/27; other schemas return `Unsupported` before property reads. TDH fields must match exact scalar sizes; native failures remain errors. Returned flows are event deltas with `windowsUdpIpV2Size`, never cumulative snapshots or payload-byte claims. Receive events reverse source/destination into local/remote roles. PID zero remains unknown; other request PIDs remain PID-only, with no synthesized start time, timestamp or socket cookie. The caller supplies the sample index and owns session authorization, loss accounting, bounded aggregation and shutdown. This ingress adapter starts no trace, retains no native buffers and does not enable system-wide collection or change capability availability. Native Windows runtime/schema qualification is pending.

The Windows IPv6 UDP translation reads exactly 16 address bytes, preserves IPv4-mapped IPv6 addresses as IPv6, and reports unknown scope IDs rather than inventing an interface. Its source contract follows [Microsoft UdpIp_TypeGroup2](https://learn.microsoft.com/en-us/windows/win32/etw/udpip-typegroup2). Native IPv6 TDH execution remains unverified.

`decodeWindowsTcpEvent` has the same borrowed-event safety contract as the UDP entrypoint. It accepts only TcpIp provider version 2 send/receive opcodes 10/11/26/27, returns TCP IPv4/IPv6 event deltas and uses the distinct `windowsTcpIpV2Size` basis. Retransmit, TCP copy, connect/accept/disconnect and other events return `Unsupported` before property reads. This avoids treating those additional observations as fresh send/receive bytes, but does not prove payload-byte accounting or complete transport coverage. Fields are read by TDH names and exact sizes, not assumed offsets shared between different event layouts. Source contracts: [TcpIp](https://learn.microsoft.com/en-us/windows/win32/etw/tcpip), [TCP IPv4 send](https://learn.microsoft.com/en-us/windows/win32/etw/tcpip-sendipv4), and [TCP IPv6 send](https://learn.microsoft.com/en-us/windows/win32/etw/tcpip-sendipv6). Native Windows TCP TDH execution remains pending.

Windows `startWindowsTrace()` explicitly creates one real-time network system logger under a fixed descriptive name. It refuses native name/GUID collisions without adopting or stopping an existing session. The owned controller exposes `loggerName()`, `readStatus()` and explicit idempotent `stop()`. Status retains native-width event/buffer loss counters, flags and effective buffer metadata without mixing their units. Startup requests 16KiB buffers, minimum 2/maximum 8 and a one-second flush interval; native effective resource use is not a hard memory bound. No consumer, elevation, ETL file, installation or automatic orphan reclaim is performed. Call `stop()` to observe cleanup errors; Drop is best effort and native calls have no hard deadline. Never stop/drop from DllMain. Process crash cleanup needs an independent host supervisor. System-scope observation remains unsupported until the consumer/lifecycle integration exists.

`decodeWindowsFlowEvent` accepts supported TCP or UDP transfer events through one borrowed-event ingress, selecting the protocol from the complete provider GUID before the shared version/opcode/property checks. The same safety and measurement limits apply. `decodeWindowsTcpEvent` and `decodeWindowsUdpEvent` retain strict provider selection and reject events from the other protocol without TDH property reads. This dispatch does not start a session, broaden collection scope, or handle retransmit/lifecycle events.

Windows `openWindowsTraceConsumer(&mut controller, handler)` opens real-time delivery for the explicit controller's native name. Opening by name does not establish protection against another privileged controller replacing that session. Create and process the consumer on the caller's chosen thread; no worker/runtime or queue is started. `process()` makes one blocking native processing call. The handler receives owned event deltas or decode/unsupported errors; true continues, false requests stop at a buffer boundary. Keep handlers fast and perform authorization before forwarding any records. Native synthetic metadata and unsupported events can produce `Unsupported`; these are not automatically fatal.

Clone `consumer.cancellation()` for another thread and call `close()` there. Close returns closed/pending/alreadyClosed; pending means buffered callbacks may still run. Callback context and native input storage remain owned until processing returns. Early-close native errors are preserved without automatic restart. Explicit `close()` reports native failure; Drop is best effort and does not stop the controller session. No hard deadline, forced cancellation of a blocked handler or crash cleanup is supplied. Use independent host supervision. Handler/decoder panics are caught before unwinding across the native ABI; the panic payload is deliberately leaked once to avoid a panicking destructor. The process-wide Rust panic hook may still log that payload, so host panic/logging policy remains the caller's responsibility. Sequence exhaustion, callback contention and synchronization failures terminate processing visibly. No event aggregation, process-start inference, complete coverage or system-scope observation support is claimed.
