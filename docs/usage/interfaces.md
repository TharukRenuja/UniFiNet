# Interfaces and counters

[Usage index](../usage.md)

## On this page

- [Read local interface addresses](#read-local-interface-addresses)
- [Link metadata and route summaries](#link-metadata-and-route-summaries)
- [Read interface traffic counters](#read-interface-traffic-counters)
- [Compare interface counter samples](#compare-interface-counter-samples)
- [Native topology invalidations](#native-topology-invalidations)

## Read local interface addresses

This optional feature uses if-addrs, which calls getifaddrs on POSIX and GetAdaptersAddresses on Windows. Dependency support is not runtime verification on every OS. Other OSes return `std::io::ErrorKind::Unsupported` from this module; they do not silently return an empty snapshot.

```toml
[dependencies]
unifinet = { path = "/path/to/unifinet", features = ["interfaces"] }
```

Call `unifinet::system::interfaces::listInterfaceAddresses()` to obtain one record per IP address, with interface name/index, address, subnet mask, optional consistent CIDR prefix, reported broadcast address, loopback/point-to-point flags and backend link-state evidence. The function is read-only and makes no outgoing network request. Errors retain their native `std::io::Error` information.

```sh
cargo run --features interfaces --example interfaces --offline
cargo test --features interfaces --offline
```

This is not a complete inventory of interfaces without addresses, gateways, DNS servers, MAC addresses or routing tables. Indices are transient. IPv6 scope IDs are not exposed. POSIX RUNNING flags and Windows operational states are distinguished by `stateBasis`; neither establishes internet reachability.

The native example prints only record counts to avoid exposing local addresses in logs.

The interfaces dependency is optional: interface enumeration is disabled unless the interfaces feature is selected. Accounting and standard-library system name resolution remain available by default.

## Link metadata and route summaries

Enable the optional `inventory` feature for `system::inventory::listInterfaceLinks()` and `listRouteSummaries()`. Native getifs calls supply link name/index, local MTU and optional MAC address, including links without assigned IP addresses. Route rows include interface index, destination/prefix, optional gateway and a default-route flag.

Both operations preserve native I/O errors and perform no outbound probe or network configuration change. Other OSes outside Linux/Windows/macOS return Unsupported.

```sh
cargo run --features inventory --example inventory --offline
```

The example prints counts only. Returned addresses/MACs are sensitive; callers decide whether to retain or display them. Snapshots can race with interface changes and indices are not stable identities.

These are simplified routes. They omit metrics, table IDs and policy rules. Linux custom policy tables, source/TOS constraints, rejecting routes and cross-family gateways are excluded; multipath rows lose weights. macOS omits non-UP routes, with link-layer gateways having no IP value.

Windows treats a missing family table as empty. A default-route row does not identify the kernel's actual choice for a particular destination, VPN or policy. IPv6 gateway link scope requires the supplied interface index. Full policy routing, neighbors and configured DNS remain separate work. The earlier `interfaces` feature and API remain compatible.

## Read interface traffic counters

Enable `counterInfo` and call `system::counters::listInterfaceCounters(timeout, maxRecords)`. It returns cumulative receive/transmit bytes, errors and drops where the native API reports them. It also retains interface index, optional native interface ID, counter width, measurement basis and a local monotonic query envelope.

Missing counters remain None; native zero stays Some(0). The query does not capture packets, resolve peers, probe the network, change interfaces, log data or start background work.

**Linux.** The adapter uses a checked rtnetlink link dump. It prefers the 64-bit statistics attribute, otherwise retains the native 32-bit counters and labels their width. A link without statistics remains a row with unavailable counters. Short attributes are rejected before extracting fields, avoiding the upstream decoder's zero-padding behavior. These are kernel/driver link counters: Linux receive/transmit errors and drops are distinct categories, not a complete measure of every loss elsewhere in the stack.

**Windows.** The adapter uses `GetIfTable2` to read byte, error, and discard counters. It keeps the native LUID when available and frees the table after each successful native call. These are IP Helper interface octets, not process or application payload.

**macOS.** The adapter reads `NET_RT_IFLIST2` and `if_data64`. It reports receive queue drops and leaves `sentDrops` unavailable. It checks buffer sizes, versions, and lengths, with up to three allocation attempts if the native table grows.

**Do not sum all interfaces into an internet total**: loopback, virtual links, tunnels and physical interfaces can observe related traffic more than once. Driver/offload behavior and native byte definitions can differ across providers. Interface indices can be reused, counters can reset and 32-bit values can wrap.

The library does not invent interface generations, reset epochs, deltas or rates. The monotonic `queryStarted`/`queryFinished` bracket describes the API operation, not atomic hardware sample time or a timestamp portable between processes/boots. The existing per-process observation core is not automatically populated by these snapshots.

### Counter query limits

Queries need a nonzero representable timeout and a 1..=16,384 record limit, with explicit `truncated`. Duplicate indices fail validation. Linux bounds input to 1 MiB per datagram/16 MiB aggregate; macOS buffers are capped at 16 MiB with three allocation attempts.

Windows allocates the full table inside the native call before output/count validation (a 1,048,576 row sanity bound). Synchronous work can finish late, so use a worker thread. Unknown/unsupported native calls remain errors; use missing/truncated data as incomplete evidence.

## Compare interface counter samples

**Calculate a rate.** With `counterInfo`, call `system::counters::compareInterfaceCounters(&previous, &current, interfaceIndex, sameCounterEpoch)`. This is pure calculation; it starts no sampler and retains no history. Set sameCounterEpoch only when your collector knows both snapshots are from the same machine, network namespace, interface lifetime and uninterrupted counter epoch. **A matching index or native ID alone is insufficient.** Unknown continuity returns InvalidInput; the library does not establish continuity for you.

**Display the result.** Each byte/error/drop field becomes `counterChange::available { delta, perSecond }`, `unavailable`, or `decreased`. Missing values remain unavailable; true zero deltas remain available zero. Decreases can mean reset, wrap or discontinuity; no wrap amount is inferred. A reset that grows beyond the previous value is undetectable from these samples, which is why external continuity matters. Exact integer deltas are retained alongside floating-point rates.

**Interpret the estimate.** Rates divide by the difference between local query completion times. Both query durations are returned to expose sampling uncertainty. Native caching and scheduling mean this is an estimate, not an exact hardware rate or physical rate bound. Queries must have ordered, non-overlapping envelopes with positive completion-time separation. Different providers, native IDs (including changes in availability), measurement bases, widths, ambiguous rows or values exceeding a declared 32-bit width are rejected. An absent row returns NotFound even in a truncated result; this does not imply interface removal. No link rates are combined into total process traffic.

## Subnet and scoped address metadata

Interface subnet metadata comes from the existing if-addrs backend. `prefixLength` is absent if the reported prefix conflicts with the mask, exceeds the family width or describes a noncontiguous mask. The raw `subnetMask` remains available. Broadcast addresses are retained only when reported; none are generated.

On POSIX the backend can substitute a zero mask when a native mask is unavailable, so a reported `/0` cannot establish that the OS explicitly supplied a mask. IPv6 scope IDs remain unavailable. The extra public fields require callers constructing `interfaceAddress` literals to supply them; existing query callers retain the same function signature.

`system::interfaces::listScopedInterfaceAddresses(maxRecords)` reads native address locations separately from the older subnet/state snapshot. Linux preserves each IPv6 address and its native `sin6_scope_id` from the same `getifaddrs` row. A reported zero remains `Some(0)`; IPv4 has `None`.

The optional interface index comes from a separate name lookup, can race interface changes and is never substituted for a zone. Names/indices are transient; separate calls are not one atomic network snapshot.

The output limit is 1..=16384. `truncated` reports additional supported rows or the 65536-native-row traversal ceiling. Native enumeration can allocate its full list and block before wrapper bounds apply; this is not a hard allocation/deadline guarantee. The native list is released after copying.

Only IP address rows are returned, without probes or settings changes. The existing address/subnet query remains separate and available on all three platforms.

Windows scoped addresses use `GetAdaptersAddresses` unicast rows (`windowsAdaptersUnicast`). The native IPv6 scope is retained independently of `Ipv6IfIndex`; IPv4 uses the adapter IPv4 index. Names are friendly names, with native adapter ID as a fallback, and are not guaranteed unique. The query includes configured unicast addresses without asserting DAD success, preferred status, active connectivity or complete coverage of compartments.

Duplicate configured addresses are retained. Native adapter/row versions, pointers, strings and socket lengths are checked; cycles fail explicitly. Address output truncates at the requested limit; traversal ceilings fail rather than silently claiming completeness. The shared adapter allocation is capped at 1 MiB with three growth attempts, but native work has no hard deadline.

macOS scoped addresses use `getifaddrs` with checked native sockaddr lengths and the existing macOS IPv6 embedding-mode decoder. The embedding mode is read before and after enumeration; an unknown mode fails explicitly and a changed mode returns `Interrupted`. Conflicting embedded and explicit zones are rejected.

Normalized IPv6 zones preserve zero as `Some(0)`; no interface index is substituted. Linux/macOS share owned-list traversal and cleanup, while family/layout conversion stays in each native adapter. The output/native-allocation limits described above still apply.

## Native interface kinds

Enable `linkInfo` and call `system::links::listInterfaceKinds(timeout, maxRecords)` on a worker. Its provider tag defines the numeric namespace: Linux `nativeType` is ARPHRD and optional `nativeKind` is IFLA_INFO_KIND; Windows uses IF_TYPE plus `nativeTunnelType` only for IF_TYPE_TUNNEL; macOS uses IFT from public routing-interface data.

Raw unknown values remain available. Linux unknown ARPHRD values are read directly from the wire because the upstream enum otherwise normalizes them.

This lists native type evidence for all visible interfaces. A missing kind, an Ethernet type or a missing TunnelType does not prove physical hardware or absence of a VPN. A tunnel/encapsulation type does not prove encryption, traffic coverage or ownership. No interface-name heuristic is used.

Native data beyond these selected fields is not interpreted. There is no interface creation/configuration, packet I/O, address/route change or background monitoring.

Indices are transient and can be reused. Windows `nativeInterfaceId` is the interface's native LUID when nonzero; it differs from RAS logon-session metadata. Queries and later joins to counters/addresses are not atomic or retained lifetime references. Monotonic query timestamps bound local work, not a simultaneous kernel/hardware sample.

Use a nonzero timeout and1..16384 record limit; truncation is explicit. Linux reuses checked kernel-unicast/sequence/multipart/error framing, with1MiB datagram/16 MiB aggregate bounds and strict duplicate/string/nested-attribute checks. Netlink socket access is required; the library does not relax a host service's sandbox.

Windows copies a bounded prefix after GetIfTable2; the OS allocates the full native table before its1,048,576-row scan bound. macOS uses the existing bounded NET_RT_IFLIST2 reader. Native calls/allocations can exceed a cooperative deadline or occur before copy bounds. Native Windows/macOS runtime remains unverified.

`cargo run --locked --features linkInfo --example kinds` prints provider/counts only. Linux live query and bounded-read test pass here. Later ordinary-account gates are `tests/native/kinds.ps1` on Windows and `sh tests/native/kinds.sh` on macOS. `tests/kinds.c` checks the consumed native field widths, including Linux's raw ARPHRD offset; Linux/MinGW compilation passes, Apple SDK compilation is pending. These gates do not create tunnels or change networking.

## Native topology invalidations

Optional `topology` exposes `system::topology::openTopologyWatcher()` and caller-driven `readChanges(maxEvents)` for native Linux, Windows and macOS link/address/route invalidations. Open before collecting snapshots. The first batch has `resyncRequired=true`; reread subscribed domains and continue draining.

Messages invalidate cached views rather than reconstructing exact object histories. Subscribe/snapshot/drain is not atomic and silence does not prove an unchanged network.

Reads never wait: each call consumes at most32 datagrams of64KiB and returns at most1..256 change records. `budgetExhausted` requests another read. Overflow, malformed/unknown/truncated records and discarded events set `resyncRequired`; native errors also require dropping assumptions about cached state.

A retained socket stays in its creation network namespace. No worker thread or configuration mutation occurs. Linux/macOS `AsFd` supports caller-owned readiness integration; external reads or socket changes can consume/change the same queue.

Windows uses IP Helper callbacks with a256-entry local queue; no library worker thread is created. Native callback producers may coalesce changes. Call `close()` to observe cancellation errors; Drop retries cleanup and conservatively retains callback memory if cancellation cannot be acknowledged.

Cancellation may block and has no deadline. macOS uses PF_ROUTE with public routing headers. It may silently drop broadcasts, so periodically reconcile snapshots even when `resyncRequired` is false. Its socket flag setup has a fork/exec race window; coordinate process creation. Ordinary Linux subscription/read and parser/queue models are tested; actual Windows/macOS delivery, cancellation, ABI and overflow qualification remain pending.
