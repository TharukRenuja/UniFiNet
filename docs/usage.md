# Use unifinet

`unifinet` is the working name for a reusable Rust networking foundation. Its first version contains Aura's existing bounded observation accounting engine. It has no Aura, GUI, SQLite, D-Bus or OS-service dependency. It does not install services, capture packets or modify firewall rules.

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

Call `unifinet::system::interfaces::listInterfaceAddresses()` to obtain one record per IP address, with interface name/index, address, loopback/point-to-point flags and backend link-state evidence. The function is read-only, needs no Aura daemon and makes no outgoing network request. Errors retain their native `std::io::Error` information.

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
