# Routes and neighbors

[Usage index](../usage.md)

## On this page

- [Route records](#read-native-route-records)
- [Route lookups](#destination-route-lookup)
- [Next hops](#next-hop-objects)
- [Neighbor cache](#read-the-neighbor-cache)

## Read the neighbor cache

Enable `neighborInfo` and call `system::neighbors::listNeighbors(system::addressFamily::ipv4, timeout, maxRecords)` or choose ipv6. It reads the current process's visible native cache, retaining interface index, IP address, optional native scope, variable-length link address, normalized state, raw native state/flags and router flag.

Missing link addresses remain None; do not assume every link address is an Ethernet MAC. A cache entry does not prove a device is currently present, trusted, reachable or on the route for your connection. No ARP/ND discovery, probes, resolution requests, cache writes or route changes are issued.

Linux uses NETLINK_ROUTE with family validation and the same checked multipart framing/transport as the socket reader. It preserves failed, noArp, permanent and unknown/composite state codes; interface index provides context for link-local IPs, while per-address scope remains unreported. Link-address attributes are bounded to 256 bytes; duplicate required fields or missing IP destinations fail rather than creating plausible rows.

This reads IP neighbors, not the bridge forwarding database or every routing/network namespace. Linux reports optional `cacheAges` in `USER_HZ` ticks when the kernel supplies them. Policy routes and unmodeled neighbor attributes remain outside this snapshot.

Windows uses GetIpNetTable2 and frees the returned native allocation on every successful-call exit path. It preserves IPv6 scope, native state and flags; native unreachable remains distinct from Linux failed. A zero-length physical address remains None, while up to 32 supplied bytes are retained.

Documented ERROR_NOT_FOUND means that family has no entries; other native error codes remain errors. Windows allocates the full table inside the synchronous API before output/row-count bounds can be checked, so the library cannot cap that native allocation or cancel the call in progress.

Queries require a nonzero representable timeout and 1..=16,384 output limit. Linux enforces 1 MiB per datagram and 16 MiB aggregate response bounds; Windows rejects implausible counts over 1,048,576 rows and translates only the requested number. `truncated` reports more rows than the output limit.

Deadlines are checked during work, but native blocking/scheduling can finish late. Use a worker thread and treat any native error or truncated result as incomplete evidence. The library does not persist these potentially sensitive addresses.

Linux, Windows, and macOS use separate neighbor-cache providers. macOS rows retain unknown normalized reachability when the native cache lacks it.

## Read native route records

Enable `routeInfo` and call `system::routes::listRoutes(system::addressFamily::ipv4, timeout, maxRecords)` or choose ipv6. The response retains destination/source prefixes, optional address scopes, preferred source, table/metric information, native type/protocol/scope/flags, type-of-service selector and next-hop references where available.

Native numbers have provider-specific meanings. Source/selector/table fields that a provider does not report remain None.

Linux uses a family-specific rtnetlink dump without restricting it to the main table. Local, rejecting and other native route types remain rows rather than being filtered out. Extended table attributes override the narrow header ID. Missing zero-length destinations become the native unspecified default prefix; missing nonzero-prefix addresses and duplicate modeled attributes fail validation.

Native multipath is retained in `nextHops`, including raw hops, interface and flags. Known unicast paths expose weight (native hops + 1); other route kinds retain raw hops without a weight interpretation, because multicast can use it as a TTL threshold. A top-level path stays separately in `directNextHop`, even when native multipath is also present; the library does not choose between them.

Cross-family IP gateways are supported. A `nextHopId` is a native reference, not an expanded next-hop object/group.

### Read routes and next hops together

For a combined read, use `system::routes::listRouteGraph(family, timeout, maxRoutes, maxNextHops)`. It reads the route family first, then next-hop objects with the remaining shared budget. `routesCompletedAfter`, `nextHopsStartedAfter` and `nextHopsCompletedAfter` are elapsed offsets from the call start; absent next-hop completion offsets mean the shared deadline expired before that read began.

If next-hop retrieval is unsupported or fails, the route snapshot is still returned and `nextHops` contains the error kind and message. Call `routeGraphSnapshot::resolveRouteNextHops(routeIndex, maxObjects)` to traverse the selected row’s referenced object/group graph. It returns `None` when the route has no next-hop object ID, and otherwise preserves resolver missing-ID and truncation evidence; it does not flatten groups or predict forwarding.

The two native reads are sequential, not atomic, so network changes between them can make references appear missing or stale. This view does not predict forwarding.

### Watch for changes during the read

When both `routeInfo,topology` are enabled, `listObservedRouteGraph` also subscribes to route and next-hop invalidations before taking the graph snapshot. It returns notifications observed after the baseline drain and marks queue overflow/loss as `resyncRequired`; on Windows/macOS the next-hop watcher may be unsupported and is returned as such.

A clean interval means only “no change was observed”: notifications can coalesce or be silently lost, and the underlying route and next-hop dumps remain separate and non-atomic. Any reported change means the graph may overlap an update and should be reread; `resyncRequired` means the notification stream itself is incomplete.

### Windows route records

Windows uses GetIpForwardTable2 and frees its native allocation on all successful-call exit paths. It retains prefix/gateway scope and interface, raw route protocol and metric offset. An unspecified native next hop is represented as no gateway for that direct path.

Linux table IDs, route kinds, source selectors and weighted multipath are not invented for Windows rows. Its metric excludes the interface metric; the native u32::MAX unused-metric sentinel is retained. Do not rank routes across providers or compute preference from this value alone.

Windows lifetimes, age, origin, publication and loopback booleans are outside this model.

`unhandledAttributes` lists native attribute IDs omitted from Linux translation, including encapsulation, extra metrics and other selectors. Nested path omissions stay on that path. It is an aid to identifying incomplete translation, not a promise that an empty list means complete routing semantics.

Policy rules, next-hop group resolution, all compartments/namespaces, multicast/MPLS families, route updates and forwarding predictions remain separate work. Existing `inventory::listRouteSummaries` keeps its earlier simpler contract.

The query requires a nonzero representable timeout and 1..=16,384 output limit. Linux bounds datagrams to 1 MiB and aggregate input to 16 MiB, validates dump identity/completion/errors, and limits a multipath attribute to 4,096 paths.

Windows checks its native count/row layout, rejects counts over 1,048,576 and translates only the requested number; the OS allocates its full table before these limits can be checked. Both report output truncation. Synchronous calls/scheduling may exceed the deadline; use a worker thread.

Native errors are preserved except Windows' documented ERROR_NOT_FOUND no-entry result. No route changes, discovery probes, logging or persistence occur in the library.

## Read macOS neighbor-cache entries

`listNeighbors` now reads family-specific NET_RT_FLAGS/RTF_LLINFO routing-cache entries on macOS. It returns IP addresses, native IPv6 scopes when available, interface indices, variable-length AF_LINK addresses and raw route flags. It does not resolve names, probe neighbors, populate the cache or change routes.

Only link-layer cache entries are included; an IP gateway is not treated as a neighbor link address.

Reachability `state` is unknown, `nativeState` is None and `isRouter` is None: this cache view does not expose those facts. No static/reject flag is promoted into a reachability state. Missing link addresses remain None. IPv6 embedded scope mode is checked before/after the read; conflicting address scopes fail.

The AF_LINK neighbor index takes precedence for interfaceIndex; the routing-header index is retained separately in nativeRouteInterfaceIndex and may legitimately differ. Linux/Windows report None for that separate index. Code constructing neighborRecord literals must initialize the new field.

Link addresses may be longer than a six-byte Ethernet MAC. This is a native cache view, not a complete device inventory or proof that a device is present.

Native buffers are capped at 16 MiB and retried at most three times on native ENOMEM growth failures. Version, message length, native error, sockaddr mask/length/padding and link-address lengths are checked. Results respect the requested 1..=16,384 limit and report truncation. Calls use the existing cooperative deadline; kernel calls may return late. Native permissions and errors remain visible.

API correction: `neighborRecord.nativeState` is now Option<u32>. Linux/Windows preserve every existing code as Some(code), including Some(0). Callers must handle None rather than substituting a native zero. No stored-data/IPC schema is changed by this Rust model correction; rebuild source consumers. macOS C SDK layout checks and actual cache reads remain pending.

Run the existing `tests/macos.c` SDK gate on a Mac, then ordinary-account `cargo test --features neighborInfo --lib --test neighbors --offline`. Do not use sudo to hide a permission failure.

## Read macOS routing-table records

The same `routeInfo`/`listRoutes` API now reads family-specific NET_RT_DUMP routing messages on macOS. It uses the shared bounded routing sysctl reader and sockaddr validation, retaining host/subnet/default prefixes, scoped IP gateways, interface indices and raw native route flags. Host flags supply full-width prefixes.

Compact sockaddr netmasks are expanded with trailing zero bytes; non-contiguous masks or missing masks on non-host routes return Unsupported rather than a guessed prefix.

AF_LINK gateways contribute an interface, without turning their bytes into an IP gateway. If link-address bytes cannot be represented by routeGateway, native slot 1 is recorded in unhandledAttributes. Other unmodeled sockaddr slots are reported by their native RTAX index. Interface addresses are not promoted into preferredSource, and rmx_hopcount is not misrepresented as a route priority.

Missing table IDs, source selectors, protocol/kind/scope codes, metrics, next-hop IDs and multipath weights remain unavailable. Raw route flags can identify native rejecting, local, cloned or interface-scoped behavior; the library does not turn reported gateway metadata into a forwarding prediction.

Even an empty unhandledAttributes list does not cover omitted native header metrics or policy.

IPv6 uses the same checked scope decoder as Mac sockets/neighbors and brackets the read with stable native scope-mode checks, including for scoped cross-family IP gateways. No route changes, name resolution or probes occur. Output limits and cooperative deadlines match other route adapters; native calls may return late. Windows/Linux routes retain their existing behavior.

## Destination route lookup

With `routeInfo`, `system::routes::lookupRoute(destination, timeout)` asks the OS for a destination-only outbound route decision, returning `routeLookup { provider, destination, selectedSource, route }`.

Linux uses a single bounded RTM_GETROUTE reply, current network namespace and effective UID; it does not dump then approximate the best route. Native errors such as unreachable destinations are preserved. This sends no network probe and modifies no routing settings.

A successful result describes the query context at that moment. It does not predict routing for an application's differently bound socket, source/interface selector, firewall mark, transport ports, cgroup policy, later policy changes or IPv6 zone selection. No implicit process attribution or guarantee of successful connectivity follows.

Caller/broker context matters, especially if the caller runs as root. Scope selection and additional selectors are not supported yet. Windows selects an interface with `GetBestInterfaceEx`, then queries `GetBestRoute2` constrained to that interface. These are two native calls and can race with routing changes; the returned route must match the selected interface.

The selected source and its reported IPv6 scope are retained separately from the route prefix/preferred-source fields. macOS uses a dedicated nonblocking routing socket with a bounded RTM_GET exchange. PID/sequence matching separates its response from unrelated events; native errors are preserved.

It reports no selected source (`None`) because interface-address information is not proof of source selection. Native IPv6 scope mode is checked before and after the query.

Windows code and native tests compile/link, but runtime behavior still needs a Windows machine. The blocking native work may overrun the requested deadline, so use a worker thread.

Its routing socket is closed on success, error or timeout; unrelated native events are bounded to 64 receive attempts. Socket flags are configured with close-on-exec after creation; no atomic fork/exec inheritance guarantee is claimed.

Enable both `capture,packetInfo` to call `capturedPacket::decodeMetadata()`. **Supported link layouts** include Ethernet with up to three VLAN tags, native raw IP and IPv4/IPv6, Linux cooked v1/v2, native NULL and LOOP loopback, PPP/PPPoE, and supported 802.11 data frames with or without Radiotap.

The bridge validates record and header lengths before decoding an IP snapshot. Unknown layouts, protocols, and hardware types return errors. MACsec and foreign savefile decoding are outside this bridge. Metadata omits VLAN, interface, and direction fields.

Native raw IP uses DLT12 on supported hosts; savefile LINKTYPE101 is deliberately rejected here. NULL loopback family encoding is host-specific, including Npcap's documented IPv6 value24, rather than Winsock's value23. This method accepts records originating on the current supported host, not arbitrary imported pcap files.

It returns the existing explicit `incompletePayload` result and retains no payload. Native captured/reported lengths remain separate evidence of truncation.

## Routing-policy snapshots

With `routeInfo`, `system::policy::listRoutingRules(family, timeout, maxRecords)` reads a bounded, read-only policy-rule snapshot. Linux uses the existing checked rtnetlink transport; Windows/macOS currently return `Unsupported`. This is separate from route tables and `lookupRoute`: it does not install rules, follow goto/table references or evaluate a socket's forwarding decision.

Records retain source/destination prefixes, table ID, priority, raw action/flags/TOS, interface names, marks/masks, 64-bit tunnel IDs, inclusive UID/port ranges, IP protocol, goto targets, suppressors, layer-3 master indication and rule-origin protocol. Unknown attribute IDs stay visible. Extended table IDs override the narrow header value.

Native omissions remain `None`; in particular Linux can omit a zero priority or mark, so omission does not prove that no such value applies. Native all-ones suppressor values are preserved. Unknown actions, inversion flags and unhandled selectors prevent treating these records as a complete policy evaluator. Prefix scope IDs are not inferred.

Limits: nonzero representable timeout, 1..=16384 output records, shared 1 MiB datagram/16 MiB aggregate bounds and 128 attributes per row. Duplicate translated fields, malformed sizes/ranges/families/flags and invalid interface strings fail rather than broadening a selector. Output order is native and truncation is explicit.

Queries are synchronous and can finish late; use a worker. Interface strings currently require valid UTF-8. Snapshots are not atomic with route/rule changes; no logging or persistence is added.

The policy-rule backend is currently Linux-only. Windows and macOS return Unsupported for this operation.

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

Records retain native family/scope/protocol/flags, interface, optional IP gateway, blackhole/FDB roles, group type/member IDs and raw member weight/reserved bytes. High weight bytes depend on kernel ABI/version; do not assume they are valid on older kernels or reuse inline route path weights.

`nativeOperationFlags` retains native response evidence. Unknown attribute IDs stay visible; encapsulation, bucket placement and statistics are not translated. Optional `resilient` metadata retains bucket count, idle/unbalanced timer values and elapsed unbalanced time. Timer fields ending in `ClockTicks` are native Linux clock_t ticks, with optional omission distinct from zero; no milliseconds conversion or timer scheduling is inferred.

Nested unknown IDs remain visible. No IPv6 zone is synthesized. Snapshot references can disappear or change between separate queries; this API neither resolves them automatically nor predicts forwarding.

Queries are synchronous with cooperative timeouts; use a worker thread. Timeout must be nonzero/representable, output limit 1..=16384. Linux additionally bounds each native datagram to 1 MiB, received bytes to 16 MiB, each object's attributes to 128, resilient nested attributes to 128 and group members to 4096.

Oversized/malformed responses and native permission/kernel failures remain errors rather than empty success. No routes, rules, capture, logging or persistence are changed.

## Route lookup on an interface

With `routeInfo`, call `system::routes::lookupRouteOnInterface(destination, interfaceIndex, timeout)` to query the native route decision with an explicit nonzero interface index. Existing `lookupRoute(destination, timeout)` retains its destination-only behaviour. Indices are transient identifiers in the caller's native network context, not stable device identities.

Linux supplies `RTA_OIF` with the destination/effective UID; Windows passes the requested `InterfaceIndex` directly to `GetBestRoute2`; macOS supplies `RTF_IFSCOPE` and the checked 16-bit route-header index. Zero is invalid; macOS rejects indices above 65535 before native access. Invalid deadlines and native route/interface errors remain errors. This synchronous query can return late; run it on a worker thread.

An interface selector is separate from an IPv6 address zone, binding a socket, or testing reachability. The API still takes `IpAddr` and cannot represent a destination zone. Source/mark/port/protocol selectors and other network compartments are not implicitly added. Returned route/source evidence remains native, with no copied or synthesized address scope. No packets are explicitly sent and no route is changed.

## Joining route next-hop references

With `routeInfo`, call `nextHopSnapshot::resolve(route.nextHopId.unwrap(), maxObjects)` only when a route has a nextHopId. It returns borrowed reachable `objects`, unique `missingIds` and `truncated`. It performs no I/O. Obtain the snapshot separately with `listNextHopObjects` on Linux; other native object providers remain unsupported.

The pure resolver is available on every target for explicitly supplied snapshots.

The resolver follows native member IDs once each, preserving cycles, duplicate edges, weights, blackholes, resilient metadata and unknown attributes inside the original objects. It does not flatten paths, interpret weights or predict forwarding. Visit limits1..16384 include missing IDs. Input is bounded to16384 objects/65536 member edges; duplicate/zero IDs are rejected.

Input truncation propagates; exhausted traversal sets truncated without misclassifying unvisited IDs as missing. Route and object queries are separate snapshots: concurrent replacement can produce missing or changed references. Even an untruncated join is not atomic native evidence or proof of complete forwarding semantics.

## Linux routing-policy changes

`control::routes::changeGotoRoutingRule(timeout, &gotoRuleSpec, action)` explicitly jumps from matching canonical source/destination prefixes to a later priority in the same Linux rule family. Supply nonzero priority and strictly larger targetPriority; there is no table field. Add requires a free priority and exactly one existing target in a complete snapshot, followed by acknowledged selector readback.

Delete requires exact selectors and target; it permits the native unresolved-target flag so a dangling rule can be cleaned up. Other flags/selectors remain rejected. This is not target ownership, atomic graph validation or forwarding proof: serialize writers and reconcile after target changes.

No marks, automatic elevation, cleanup, retry or rollback are implied; Windows/macOS return Unsupported.

`control::routes::changeMarkedRoutingRule(timeout, &rule, mark, mask, action)` adds the same table-lookup rule with explicit packet-mark selection. The mask must be nonzero and the mark must contain only masked bits. Zero is a valid mark: Linux omits its mark attribute on readback while retaining the mask.

Marked add requires exact selector readback after acknowledgement; deletion requires matching mark semantics and the exact mask. The unmarked operation refuses marked rules. This does not mark packets, install table routes or associate executable identities. Coordinate concurrent writers; preflight/readback are not atomic ownership or compare-and-swap.

A readback failure after acknowledged installation retains effect evidence and does not roll back. Other OSes return Unsupported.

With `routeControl`, `control::routes::changeRoutingRule(timeout, &routingRuleSpec, routeAction)` adds or deletes a static source/destination table-lookup rule in the calling thread's current Linux network namespace. Supply same-family canonical `routePrefix` values, no scope IDs, and explicit nonzero priority/table ID.

This preserves Linux routing-policy semantics; Windows/macOS return Unsupported. No default dependency changes.

The operation first requires a complete bounded snapshot. Add refuses any occupied priority; delete requires exactly one fully matching supported rule, static origin protocol, and no extra selectors/unknown attributes. The native request includes source, destination, priority, extended table and static protocol.

This check does not lock out another routing manager: coordinate every writer. A priority or protocol value is not ownership.

Success is native acknowledgement, not forwarding/reachability, persistence or a retained rule lifetime. No automatic elevation, retry, replacement, cleanup or rollback occurs.

Errors can retain `networkChangeError` with submission/acknowledgement/native-code evidence. Process exit does not remove a successfully installed rule. Read [native script effects](../check.md#native-script-effects) before isolated native validation. Raw rule Debug contains addresses.

Windows `topologyWatcher` implements `std::os::windows::io::AsHandle` for an owned unnamed manual-reset readiness event. Wait on the borrowed handle, then call `readChanges`; the initial event is signaled so the first wait leads to the required snapshot. Partial drains keep it signaled while queued records remain.

Producer enqueue/signal and drain/reset share the queue lock, preventing a reset from erasing a concurrent enqueue. Unknown/overflow notifications also wake for resynchronization. Terminal callback failure requests wakeup and reads return an error. The event lives with the retained callback context through cancellation, including conservative retention if cleanup cannot be acknowledged.

The borrowed event is wait-only for callers: never close, set or reset it, and do not retain a raw handle after the borrow/watcher lifetime. No library polling thread is created. Native event operations can fail; use bounded waits and reconcile snapshots rather than treating silence as proof of unchanged topology.

Native Windows execution of readiness/queue/close behavior remains pending. Linux/macOS continue to expose borrowed socket readiness through `AsFd`.

## Linux routes referencing next-hop objects

With `routeControl`, `control::routes::changeNextHopRoute` accepts a `nextHopRouteSpec` containing a canonical `routePrefix`, nonzero table/priority and an existing namespace-local next-hop ID. Add is exclusive, never replacement; its bounded complete reference graph must contain no missing, blackhole or FDB objects.

No inline interface/gateway, next-hop creation/deletion, group flattening, persistence, retry or elevation occurs. Kernel errors remain native; `networkChangeError` retains possibly-applied submission phases.

Delete first requires one matching static unicast route in a complete family snapshot. Known native compatibility path projections are accepted without sending them back as inline selectors; unknown route/path attributes reject. Native IDs and route snapshots can race other managers, so the caller must coordinate writers; IDs do not prove ownership or preserve object lifetime.

Requests can interrupt traffic. Acknowledgement is not reachability, forwarding prediction or atomic route/object consistency. Windows/macOS return Unsupported. Raw Debug exposes prefix/ID metadata.

`changeNextHopObject` adds exclusive static single-path Linux objects from `nextHopSpec` (nonzero ID/interface, explicit family, optional same-family unicast gateway). Delete requires an exact supported object and complete object/IPv4/IPv6 route snapshots with no group or IP route references.

Group, blackhole, FDB, encapsulation, replacement and automatic teardown are separate unsupported operations. Kernel gateway reachability errors stay native. Preflight is not atomic: coordinate writers, because a reference or ID replacement racing deletion can affect dependent routing. No persistence, retry, rollback, elevation or ownership capability is supplied.

`changeNextHopGroup` creates exclusive static Linux hash-threshold groups from `nextHopGroupSpec` and ordered `nextHopGroupMember` values. IDs must be distinct/nonzero and different from the group ID; weights are1..65535 and groups contain1..4096 existing single-path non-blackhole/non-FDB members.

No group nesting, resilient groups or live replacement/member updates are performed. Creation verifies native group metadata/member order/encoded weights after acknowledgement. Weights above256 also require the native reserved-zero response capability, avoiding assumptions about historical reserved bytes.

If readback is incomplete/different/late, the error reports acknowledged creation; the group can already exist and is not automatically removed or retried.

Deletion requires exact native metadata/order/weights with no group or IPv4/IPv6 route references in complete snapshots. These reads cannot prevent concurrent ID/reference changes; the host must coordinate writers. Native hash choice, forwarding ratios, failover and route compatibility projections are not inferred from successful readback.

Windows/macOS return Unsupported. No persistence, credentials, elevation or ownership capability is supplied.

`changeResilientNextHopGroup` uses the same member specification with explicit `resilientNextHopOptions`: nonzero `bucketCount`, `idleTimerClockTicks` and `unbalancedTimerClockTicks`. Timers are Linux clock_t units, not milliseconds or kernel jiffies. Zero unbalanced timer permits indefinite imbalance while buckets remain busy.

No implicit defaults, timer conversion or power-of-two bucket restriction is invented. The native readback must exactly match bucket count/timers, ordered members and weights; native normalization can therefore return an error after acknowledged creation. The changing `unbalancedTimeClockTicks` observation is never treated as a configuration key.

The same exact deletion/reference guards apply. This API creates/deletes configurations; it does not replace groups, migrate buckets, guarantee undisturbed flows, qualify hardware offload or prove forwarding distribution. No automatic rollback/retry/elevation occurs. Native unsupported/permission failures remain errors; Windows/macOS return Unsupported.

## Resilient next-hop buckets

`system::nexthops::listNextHopBuckets(timeout, maxRecords)` (routeInfo) reads Linux resilient-group bucket assignments in the current network namespace. Returns group ID, zero-based bucket index, assigned next-hop ID, raw clock_t idle time when present, native header fields and unknown attribute IDs.

The query accepts a limit of 1 to 16,384 records and a cooperative deadline, with a 16 MiB input cap and explicit truncation. No mutation, atomic join with routes/groups, per-flow prediction or live subscription. Other OSes return Unsupported; Linux kernel errors remain errors.

## Watch and replace Linux next-hop objects

`system::topology::openNextHopWatcher()` (`topology`) explicitly subscribes to Linux next-hop notifications in the creation network namespace. It returns the existing bounded caller-driven watcher with `topologyDomain::nextHop` changes for emitted object/group/bucket notifications. Subscribe before object/bucket snapshots; initial/loss/overflow requires fresh snapshots.

Group member details are reread through routeInfo snapshots, not inferred from notification counts. The original topology watcher retains its link/address/route subscription. Other OSes return Unsupported for this separate next-hop watcher. No background polling or network mutation is performed.

Notifications can coalesce and do not promise every autonomous bucket migration; periodic reconciliation remains necessary. Existing exhaustive topologyDomain matches must handle the new variant.

`control::routes::replaceNextHopGroup(timeout, expected, replacement)` (`routeControl`) explicitly replaces one Linux static hash-threshold group at the same nonzero ID. Both specs must contain distinct valid single-path members and positive weights. Complete preflight requires the native group to exactly match expected configuration and replacement members to exist.

The request uses REPLACE without CREATE; successful acknowledgement is followed by exact member/weight readback. Resilient groups and Windows/macOS return Unsupported. Existing routes referencing the group can change forwarding immediately.

Serialize other network configuration writers: the expected-state check is a preflight snapshot, not a kernel compare-and-swap or ownership/lifetime handle. A concurrent ID replacement can race it. Submission/readback errors preserve networkChangeError phase/effect evidence; never infer rollback, automatically retry, or restore old members blindly. No permission prompt, service or background worker is created.

`control::routes::replaceResilientNextHopGroup(timeout, expected, expectedOptions, replacement, replacementOptions)` extends expected-state replacement to Linux resilient groups. IDs and nonzero bucket count must remain unchanged; member selection/weights and both explicit native clock_t timers may change.

Complete preflight verifies the expected group configuration and new members; acknowledged replacement is followed by exact configuration readback. Dynamic unbalanced time is not compared as configuration. Existing referenced routes may change immediately. Caller writer coordination and error-effect handling remain required, with no automatic rollback/retry or group-kind conversion. Other OSes return Unsupported.

The kernel controls bucket redistribution and timing; this API does not promise immediate balance, per-flow affinity or hardware offload. See the [kernel resilient next-hop documentation](https://www.kernel.org/doc/html/latest/networking/nexthop-group-resilient.html) for the native algorithm and units.

Goto semantics follow the [Linux rtnetlink rule specification](https://docs.kernel.org/next/networking/netlink_spec/rt-rule.html) and [kernel forward-jump validation](https://github.com/torvalds/linux/blob/master/net/core/fib_rules.c).

## Inline multipath route control

With routeControl, `control::routes::changeMultipathRoute(timeout, &multipathRouteSpec, action)` exclusively creates or explicitly deletes a static Linux inline multipath route. Supply a canonical destination with no scope ID, nonzero tableId/priority and2..=256 distinct interfaceIndex/gateway pairs in native member order.

Each weight is1..=256. Gateways must be the destination family, nonzero and unicast; interfaces must fit native signed indices. IPv4 permits on-link members.

Linux rejects device-only IPv6 inline multipath: every IPv6 member needs a gateway, otherwise this operation returns Unsupported before submission. Windows/macOS return Unsupported rather than synthesizing Linux semantics.

Complete bounded preflight rejects an occupied destination/table/priority on add; deletion requires exactly one supported static unicast shape with matching ordered members and weights. Add acknowledgement is followed by exact readback. The shared ACK reader narrowly handles Linux IPv6 multipath insertion clearing EXCL in its echoed request header; request type, sequence, port, length and other flags remain checked.

Kernel behavior is visible in [ip6_route_multipath_add](https://code.googlesource.com/linux/torvalds/linux/+/9f7853d7609d59172eecfc5e7ccf503bc1b690bd/net/ipv6/route.c); wire fields follow the [route specification](https://docs.kernel.org/netlink/specs/rt-route.html).

Coordinate every native writer: preflight/readback do not provide atomic ownership, retained interface lifetime or protection from ID reuse. Errors after submission may leave state installed or uncertain; inspect networkChangeError and reconcile before another mutation. There is no automatic rollback, replacement, cleanup, elevation, service or persistence.

Successful configuration does not prove actual weighted forwarding, per-flow affinity, reachability or hardware behavior. Raw Debug includes route addresses.

## macOS route interface indexes

macOS route snapshots use the route-header interface index when available. Differing link-layer gateway/interface indices do not invalidate the route; their attribute slots are reported as unmodeled so callers do not mistake the simplified next-hop model for complete link metadata.

## Marked route lookup

routeInfo adds lookupRouteWithMark(destination, optionalInterfaceIndex, packetMark, timeout). Linux sends an explicit RTA_MARK, including zero, with the existing current effective UID and optional output-interface selector. This asks the kernel for an outbound decision; it sends no packets and does not set a socket mark or change routing policy. Other platforms return Unsupported after argument/deadline validation.

The answer reflects current policy for those inputs. Source address, protocol, ports, ingress interface and other selectors remain unspecified; it cannot guarantee the route of an application socket with different context. Kernel errors and cooperative deadline limits remain visible. Capability discovery adds inspectionOperation::markedRouteLookup, requiring exhaustive matches to be updated.

Mark semantics follow [iproute2 route get](https://man7.org/linux/man-pages/man8/ip-route.8.html).

## Combined route selectors

routeInfo exposes routeLookupSelectors with optional interfaceIndex, sourceAddress, packetMark, flow and ingressInterfaceIndex, plus lookupRouteWithSelectors(destination, selectors, timeout). Default selectors keep native defaults. Sources must match the destination family and exclude unspecified, multicast and global-broadcast addresses; the OS retains responsibility for further validity. No socket binding, packet transmission or policy change occurs.

| Backend | Source selector | Interface | Packet mark | Protocol/ports | Ingress |
| --- | --- | --- | --- | --- | --- |
| Linux rtnetlink | RTA_SRC, optional | Optional | Optional, including zero | Optional | Optional; source required |
| Windows IP Helper | GetBestRoute2 source input; requires explicit interface | Required with source, optional otherwise | Unsupported | Unsupported | Unsupported |
| macOS routing socket | Unsupported | Optional | Unsupported | Unsupported | Unsupported |

Unsupported combinations return Unsupported; selectors are never silently dropped. Other native selectors remain unmodeled, and the result does not guarantee a real packet or socket's path. Requested source is distinct from native selectedSource: missing reply evidence is retained as missing.

Windows behavior follows the documented [GetBestRoute2 contract](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getbestroute2). Capability discovery adds sourceRouteLookup, requiring exhaustive matches to be updated. Existing lookupRoute, lookupRouteOnInterface and lookupRouteWithMark remain available.

The optional flow is routeFlowSelector { ipProtocol, sourcePort, destinationPort }. Linux encodes RTA_IP_PROTO and optional RTA_SPORT/RTA_DPORT (network-order ports) alongside source/interface/mark inputs. It accepts raw protocol numbers and optional u16 ports, including zero; native kernel validation and errors are retained for unsupported combinations.

Absent flow retains the old lookup inputs. Windows/macOS reject flow selectors with Unsupported before native lookup. Capability discovery adds transportRouteLookup. Downstream routeLookupSelectors struct literals must add flow or use ..Default::default().

The isolated route runner verifies UDP protocol plus asymmetric source/destination ports selects a dedicated policy table on IPv4/IPv6; nonmatching source port, destination port, TCP and absent ports do not match that rule. It sends no test packets. Kernel route selection alone does not establish firewall admission, reachability, namespace-wide atomicity or application-socket equivalence.

For Linux forwarding queries, supply nonzero ingressInterfaceIndex and a valid sourceAddress. The adapter sends RTA_IIF and omits RTA_UID; absent ingress retains current-effective-UID outbound behavior. Windows/macOS reject ingress selectors. Capability discovery adds forwardedRouteLookup; struct literals need the new field or ..Default::default().

The kernel may still apply UID-based policy to its synthetic ingress lookup: this was observed on the test host and matched iproute2. Omitted RTA_UID is not proof UID rules cannot affect the result. Treat this as the kernel's query result, not proof of actual forwarded-packet behavior or firewall admission.

## Linux neighbor cache ages

Neighbor records now include optional `cacheAges` with Linux confirmed/used/updated elapsed ages in USER_HZ clock ticks. These are not internal kernel jiffies, timestamps or proof of reachability. Native zero and u32 wrapping remain intact; missing attributes and other OS providers return None.

This adds a public struct field, so downstream neighborRecord literals need updating. Kernel conversion: https://github.com/torvalds/linux/blob/master/net/core/neighbour.c .
