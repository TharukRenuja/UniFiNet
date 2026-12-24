# Diagnostics and capability discovery

[Usage index](../usage.md)

## On this page

- [Check a TCP endpoint](#check-a-tcp-endpoint)
- [ICMP diagnostics](#icmp-diagnostics)
- [Explicit TCP range discovery](#explicit-tcp-range-discovery)
- [Discovering inspection and protocol entry points](#discovering-inspection-and-protocol-entry-points)

## Check a TCP endpoint

`diagnostics::probeTcp(target, timeout)` attempts one handshake with a numeric socket address and immediately releases the connection. It performs no lookup, retry or application exchange. Call it on a worker thread. The target will observe a real connection attempt; only probe destinations the application/user requests.

An invalid zero or unrepresentable timeout returns an outer error before connecting. Otherwise the report retains the target, monotonic elapsed duration and `connection`: success contains the selected local endpoint; failure contains the original I/O error, including its native code when available.

Check `connection` to determine success; receiving a report does not mean a successful connection. No diagnostic result is written to disk by the library.

This measures TCP connection setup, not ICMP latency, TLS trust, HTTP health, throughput or general internet access. Native scheduling may exceed the timeout, and there is no cancellation of an in-flight blocking call. Local tests cover handshake/close without application data, refusal/native errors and invalid deadlines.

Windows/macOS builds are checked; execution on those platforms remains pending.

With optional `diagnosticsAsync`, `diagnostics::probeTcpAsync(target, timeout).await` returns the same report on the caller's Tokio runtime with I/O and timers enabled. Its cooperative deadline starts when polled, covers connection setup and rejects late completion; the outcome remains inside `connection`.

Drop the future to release its owned connection attempt. Cancellation cannot undo packets or a handshake already observed by the peer. No task/runtime is spawned, no target DNS lookup is performed, and no application payload is sent. Runtime stalls can delay return. The blocking function remains available unchanged, with no default runtime dependency.

`diagnostics::probeTcpTargetsAsync(&targets, timeout)` probes1..=256 explicitly supplied numeric endpoints sequentially and returns ordered reports, retaining duplicates and per-target native failures. Invalid count/deadline is rejected before traffic. The timeout is per target; wrap the whole future in an overall deadline when needed.

Cancellation stops the current attempt and prevents later ones, but cannot undo traffic already sent. There is no address-range generation, discovery inference or background scan.

## Discovering inspection and protocol entry points

The dependency-free capabilities module now also exports getCompiledInspection(inspectionOperation) and getCompiledProtocol(protocolOperation). They use the same featureDisabled/notImplemented/compiled statuses as control discovery. Inspection entries cover process inventory, process-scoped sockets, global socket tables, descriptor queries, route lookup, policy rules, next-hop objects, queue disciplines, counters and interface kinds.

Protocol entries cover TCP/UDP, ICMP echo probes, async transport, local IPC, TLS, HTTP, WebSocket, QUIC/HTTP3, explicit DNS variants, MQTT3/MQTT5/TLS, SMTP and IMAP.

These calls report this crate's compiled features and implemented target adapters, not native permission, installation, connectivity or tested readiness. Feature-disabled takes precedence over missing target implementation. Protocol target qualification currently covers Linux, Windows and macOS; compiled does not claim every protocol feature/property. No trust store, runtime, DLL, socket or service is opened by discovery.

Important distinctions remain: macOS processSockets can be compiled while global socketTables is notImplemented; Linux-only policyRules/nextHopObjects/queueDisciplines stay unavailable on Windows/macOS. MQTT5 shares the mqtt feature; encrypted constructors require mqttTls. SMTP requires its own feature and applies its documented TLS contract.

Query/provider results and operation errors remain authoritative. Compile-time feature guards are still required around calls to optional APIs; a runtime metadata branch cannot make an absent Rust module compile.

This catalog currently covers the named operations, not every crate function. Existing getCompiledCapability/controlOperation and native scopes remain compatible.

## ICMP diagnostics

Optional feature icmp adds diagnostics::icmp::probeIcmp(targetIp, timeout), a single caller-runtime async probe using pinned Surge Ping 0.9.1. It emits one ICMP echo request with 32 zero payload bytes, without DNS, retries, subprocesses, settings changes or automatic elevation. Positive representable deadlines and explicit unicast numeric targets are required.

Unspecified, multicast, IPv4 limited-broadcast, IPv4-mapped IPv6 and unscoped IPv6 link-local addresses are rejected. Directed-broadcast classification is not inferred from local topology.

The report retains target, total elapsed and a response result. Response fields retain source, numeric ICMP type/code, native roundTrip and echoReply. ICMP errors can be valid responses with echoReply=false; receiving one is not echo success. Native socket errors preserve their I/O error; native timeout maps to TimedOut and other library errors remain sources.

Input validation fails before socket creation. Round-trip timing includes async scheduling and is not precise wire latency or authenticated health.

The library first attempts native datagram ICMP sockets and can fall back to raw sockets under existing privileges. Windows/macOS permission and socket behavior remain native; this crate changes no capabilities, groups or sysctls. A native receive task starts for the explicit operation. Client drop requests task abortion; cleanup completes when the runtime schedules cancellation.

Dropping the caller future cannot retract emitted packets. Whole-probe deadlines include the asynchronous send/wait but cannot preempt synchronous native setup or a stalled runtime. No packet payload is returned; report Debug and dependency debug tracing can expose target/network metadata.

## Explicit TCP range discovery

`diagnostics::discovery::discoverTcpRange(firstAddress, lastAddress, ports, timeout, deadline)` checks an inclusive numeric IPv4 or IPv6 range sequentially. It requires1..64 explicit nonzero ports, at most256 addresses and at most256 total attempts. All bounds and addresses are validated before traffic.

No DNS, application payload, automatic retries or service/device identification is performed. Unspecified, multicast, IPv4 limited broadcast, IPv4-mapped IPv6 and unscoped link-local IPv6 targets are rejected; subnet-directed broadcast cannot be inferred without the caller's network mask.

Reports preserve address order, port order, duplicate attempts and each native connection result. `plannedTargets` and `deadlineReached` expose incomplete work. Each attempt gets the smaller of its timeout and remaining overall budget; a past deadline returns no attempts. Blocking native calls can return late.

A successful handshake proves only that handshake; refusal/timeout does not prove that a device is offline. Only probe networks the host/user has explicitly selected and authorized.

## ICMP payloads and TCP batches

`diagnostics::icmp::probeIcmpSized(target, timeout, payloadBytes)` (icmp feature) requests0..65507 zero payload bytes, excluding ICMP/IP headers. Existing probeIcmp retains32 zero bytes. Length, target and positive deadline validation happen before allocation/socket creation; all previous native permission/cancellation semantics remain.

It does not set DF/hop limits or guarantee fragmentation policy, verify full echoed payload content, identify path MTU or authenticate a peer. Native errors remain errors; packet-size limits can be lower due to OS/headers/routes.

Linux controlled IPv4/IPv6 echo sizes0/1/1400/4096 and owned-socket cleanup pass; Windows test/macOS library source checks pass, native execution pending. See docs/check.md for the ordinary portable runner; active ICMP remains an explicit loopback gate.

`diagnostics::probeTcpTargets(targets, timeout)` is the blocking counterpart to probeTcpTargetsAsync, available without an async runtime or extra feature. It accepts1..256 explicit numeric SocketAddr values, validates batch size/timeout before connecting and preserves order, duplicates and per-target native failures.

Timeout is per attempt, not a whole-batch deadline; blocking calls can finish late and there is no cancellation. No DNS, target expansion, retries, task creation or application payload. The existing portable diagnostics test groups automatically include this API's controlled-loopback tests.

`diagnostics::probeTcpTargetsUntil(targets, timeout, deadline)` adds a cooperative whole-batch Instant deadline. It returns the existing tcpDiscovery report with attempted reports, plannedTargets and deadlineReached; an already-expired deadline returns empty partial evidence after validation.

Every attempt gets the smaller of its timeout and remaining budget, and no subsequent target is attempted once expiry is observed. Dispatch can be delayed after the check, native blocking calls can finish late, and an attempted late result is retained; this is not hard cancellation. Order/duplicates/native failures stay explicit.

Range discovery now reuses this implementation without changing its strict address/port input policy. No dependency changes.

`diagnostics::probeTcpTargetsUntilAsync(targets, timeout, deadline)` (diagnosticsAsync) retains completed ordered reports under a shared cooperative Instant deadline. Inputs are validated before traffic. A deadline-interrupted attempt is cancelled and omitted; compare reports.len() with plannedTargets.

Per-attempt native failures remain reports. Dropping the entire future still discards its accumulated results. Runtime stalls can delay completion; emitted packets cannot be undone.

`diagnostics::discovery::discoverTcpRangeAsync` (diagnosticsAsync) shares the blocking range API’s complete input validation, address/port ordering and256-target limit. It delegates to probeTcpTargetsUntilAsync, preserving completed results at the overall deadline; a deadline-interrupted attempt is omitted. No background tasks, DNS, retries or application payload.

## Additional compiled capabilities

Capability discovery includes `controlOperation::interfaceFairQueue`, `inspectionOperation::processImageReference` and `inspectionOperation::dnsLinkConfiguration`. Their feature and platform states stay separate from runtime permissions, kernel/provider presence and native verification. FQ-CoDel and TBF share an interface-egress scope but have different semantics; capability equality does not make their policies interchangeable.

Consumers exhaustively matching the control-operation enum must handle the added variant.
