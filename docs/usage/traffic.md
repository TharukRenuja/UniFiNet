# Traffic observation

[Usage index](../usage.md)

## On this page

- [Native traffic observation host](#native-traffic-observation-host)
- [Traffic scopes and Windows ETW](#traffic-scopes-and-windows-etw)
- [Common observation streams](#common-observation-streams)
- [Legacy JSON accounting](#legacy-json-accounting)

## Linux process-observation kernel asset

The Linux provider builds the kernel asset with `trafficObserve`. See [Linux observation requirements](../../native/linux/readme.md) for the build and measurement basis.

## Native traffic observation host

Enable `trafficObserve` for `observe::traffic::openObservation(&cgroupFile)`. `getCompiledInspection(inspectionOperation::trafficObservation)` reports feature-disabled, Linux compiled support, or an unimplemented target without opening/loading/attaching anything. Compiled support does not establish native privileges, available hooks, a successful load or runtime qualification.

Linux builds compile and embed the canonical BPF asset with clang; Linux/libbpf headers, libelf and system libbpf development libraries are required. Native BPF links, BTF and all eight supported hooks must be available. Default builds keep their existing dependency graph and do not compile BPF. Windows/macOS return `Unsupported` for this host operation.

The caller explicitly opens a cgroup v2 directory as a `File`; invalid scopes fail before kernel loading. The library accepts no runtime object bytes/path, requests no elevation, installs no service and exposes no native map handles. Caller/broker authorization and trusted build/package ownership remain required.

Programs load from the embedded asset. Partial startup errors release already acquired resources. Cgroup attachment uses BPF_LINK_CREATE directly with no legacy persistent fallback; session drop closes links before loaded programs/maps. Privileged runtime/crash cleanup still needs native verification.

`session.readCounters(sampleIndex, limit)` returns bounded typed accounting samples, measurement context, truncation and five raw loss/unsupported counters. Limits are 1–16384. `sampleIndex` is supplied by the host.

Use a fresh accounting session/baseline for every new observation session; do not merge restarted cumulative counters into the previous epoch. Counters and owner evidence are read separately and are not an atomic snapshot. No wall-clock/sample timestamp is synthesized, and there is no hard sampling deadline. Use a worker thread with host resource limits.

Unknown/shared operation identities remain explicit; observed PID/start evidence does not establish exclusive or historical ownership. Zero/invalid socket identities fail validation rather than becoming valid process records. Socket byte basis remains cgroup skb length. Counter/owner/peer/tuple losses are reported for socket counters, per-tuple samples and requested destinations.

Native iteration errors are not treated as end-of-map. Binding errors preserve available classification/source; numeric errno is available for direct native syscall failures, while libbpf-rs errors may not expose it.

Nonprivileged checks parse the actual embedded program/map schemas, validate ownership conversion, reject invalid scope and check iteration/error handling. A guarded ignored `dedicatedCgroupObservation` test is prepared for an explicitly supplied non-root cgroup containing only its own root-run test process.

Membership is read relative to the pinned cgroup descriptor with symlink rejection and a 4096-byte accepted-input bound; failure output omits member PIDs. The same bounded descriptor-relative reader checks cgroup.stat and requires zero visible and dying descendants, rejecting missing, duplicate or malformed counters.

These snapshot checks prevent pathname substitution, not concurrent privileged membership or tree changes. Build under an ordinary account; a privileged runner still needs trusted, protected execution assets rather than running Cargo as root. It is not run by default and has not been executed here.

No successful kernel load, live sampling or crash cleanup is claimed for this new Rust host.

Accounting sample, traffic identity, flow and requested-peer record `Debug` formatting omits endpoints, ports, socket cookies, sample markers, traffic totals and PID/start identifiers. Public fields remain raw and sensitive; separately logging/serializing them or native dependency output is not redacted. This changes diagnostic formatting, not returned data or equality.

`session.readFlows(sampleIndex, limit)` returns `flowSnapshot` with per-tuple cumulative byte counts, typed local/remote endpoints, TCP/UDP protocol, optional native socket cookie and `trafficIdentity`. `trafficIdentity::operation { processId, processStart }` records synchronous operation evidence; its start marker uses the snapshot's `context.processTimeBasis`.

Shared and unknown identities carry no guessed process ID. Missing socket correlation stays unknown, including races between map reads. Native cookie evidence is provider-scoped; no universal cookie is synthesized for other OSes.

These are observed tuples, not established connections or application actions. One socket can produce multiple peers; do not feed individual flow totals into socket-total accounting or add them to the same socket total.

Use the complete tuple, native source/epoch and available cookie as correlation context. The collector rejects fragmented IPv4 tuples and IPv6 fragment/encrypted/unknown-next-header tuples; `unsupportedTuples` remains visible. For IPv6 it walks at most eight hop-by-hop/routing/destination-option/AH headers using bounded native byte loads.

Truncated/oversized header chains, invalid AH size/alignment, or excessive depth remain unsupported. It locates visible TCP/UDP ports without validating option semantics, header ordering, checksums or AH integrity, and does not follow inner tunneled packets. Routing-header addresses remain the observed base-header addresses, not a synthesized final destination.

No interface/IPv6 zone is supplied in the key, so endpoint `scopeId` stays `None` and link-local addresses cannot be promoted into a uniquely scoped peer identity. Byte basis and non-atomic/truncation/loss limitations are the same as socket counters. Flow samples do not create history or store payloads.

The shared endpoint type is now `system::socketEndpoint`; the existing `system::sockets::socketEndpoint` path remains a compatible re-export when `socketInfo` is enabled. The native flow API does not require socket-table inspection.

Linux fixture tests cover native endian/header bounds, both IP families, network-order ports, same-cookie multi-peer distinction and conservative ownership correlation. Native kernel execution of the new Rust flow sampler remains pending.

Unsupported/loss counters count native observation attempts, not distinct missing connections. Zero counters do not prove complete traffic or identity coverage.

`trafficSession.readRequestedPeers(sampleIndex, limit)` returns bounded requested destinations and cumulative native hook request counts, with truncation and losses.

Linux preserves the native protocol number; only known TCP/UDP protocols receive interpreted destination ports. Unknown IPv6 zone information remains absent. These are connect attempts or send-request hook observations, including potentially failed requests, rather than established connections, per-destination bytes or every application send.

No historical request actor is inferred from the current socket owner. Cookies permit provider-scoped correlation only. Zero loss counters do not establish complete hook coverage.

Linux `missedCounterUpdates` includes packets whose native socket cookie is absent as well as failed counter-map updates. Such packets are excluded from socket totals; no zero-cookie record is emitted. Counts describe missed observations, not the number of missing bytes.

## Traffic scopes and Windows ETW

Traffic scope dispatch is explicit: `openScopedObservation(observationScope::linuxCgroup(&scope))` selects the Linux cgroup adapter. Existing `openObservation(&scope)` callers delegate to that same path. `observationScope::system` currently returns `Unsupported` on every OS without opening a collector; cgroup requests on Windows/macOS also remain unsupported.

A request never falls back to a wider scope. This additive scope API does not establish Windows/macOS collector support.

`trafficIdentity::processIdOnly { processId }` represents native request-PID evidence without a process start time. It is distinct from `operation { processId, processStart }` and cannot establish a process instance or be merged into PID/start accounting by inventing a start value. Debug output redacts its PID.

The Linux decoder still emits only its existing unknown/shared/operation evidence; its legacy accounting conversion rejects PID-only evidence. Callers exhaustively matching this enum must handle the new variant. This model addition does not enable a Windows collector.

`trafficSession::readLosses()` reads provider-tagged cumulative loss counters without iterating traffic records. Linux returns `providerLosses::linuxCgroup` with the existing five counters, leaving snapshot fields unchanged. `providerLosses::windowsEtw` models separate lost-event, lost-log-buffer, lost-real-time-buffer, unsupported-event and decode-failure counts from the owned Windows ETW session and its decoder.

Never sum fields with different units or compare cumulative counts across collection sessions. Reads are non-atomic, query truncation remains separate, and zero losses do not prove complete coverage.

On Windows with `trafficObserve`, unsafe `decodeWindowsUdpEvent(&nativeWindowsEvent, sampleIndex)` copies metadata from a caller-owned live ETW event into `decodedFlowEvent`.

The caller must keep every EVENT_RECORD pointer valid throughout the call, as during its native callback. Supported input is UdpIp provider version 2, IPv4 send/receive opcodes 10/11 and IPv6 opcodes 26/27; other schemas return `Unsupported` before property reads. TDH fields must match exact scalar sizes; native failures remain errors.

Returned flows are event deltas with `windowsUdpIpV2Size`, never cumulative snapshots or payload-byte claims. Receive events reverse source/destination into local/remote roles. PID zero remains unknown; other request PIDs remain PID-only, with no synthesized start time, timestamp or socket cookie.

The caller supplies the sample index and owns session authorization, loss accounting, bounded aggregation and shutdown. This ingress adapter starts no trace, retains no native buffers and does not enable system-wide collection or change capability availability. Native Windows runtime/schema qualification is pending.

The Windows IPv6 UDP translation reads exactly 16 address bytes, preserves IPv4-mapped IPv6 addresses as IPv6, and reports unknown scope IDs rather than inventing an interface. Its source contract follows [Microsoft UdpIp_TypeGroup2](https://learn.microsoft.com/en-us/windows/win32/etw/udpip-typegroup2). Native IPv6 TDH execution remains unverified.

`decodeWindowsTcpEvent` has the same borrowed-event safety contract as the UDP entrypoint. It accepts only TcpIp provider version 2 send/receive opcodes 10/11/26/27, returns TCP IPv4/IPv6 event deltas and uses the distinct `windowsTcpIpV2Size` basis. Retransmit, TCP copy, connect/accept/disconnect and other events return `Unsupported` before property reads.

This avoids treating those additional observations as fresh send/receive bytes, but does not prove payload-byte accounting or complete transport coverage. Fields are read by TDH names and exact sizes, not assumed offsets shared between different event layouts. Source contracts: [TcpIp](https://learn.microsoft.com/en-us/windows/win32/etw/tcpip), [TCP IPv4 send](https://learn.microsoft.com/en-us/windows/win32/etw/tcpip-sendipv4), and [TCP IPv6 send](https://learn.microsoft.com/en-us/windows/win32/etw/tcpip-sendipv6). Native Windows TCP TDH execution remains pending.

Windows `startWindowsTrace()` explicitly creates one real-time network system logger under a fixed descriptive name. It refuses native name/GUID collisions without adopting or stopping an existing session. The owned controller exposes `loggerName()`, `readStatus()` and explicit idempotent `stop()`.

Status retains native-width event/buffer loss counters, flags and effective buffer metadata without mixing their units. Startup requests 16 KiB buffers, minimum 2/maximum 8 and a one-second flush interval; native effective resource use is not a hard memory bound. No consumer, elevation, ETL file, installation or automatic orphan reclaim is performed.

Call `stop()` to observe cleanup errors; Drop is best effort and native calls have no hard deadline. Never stop/drop from DllMain. Process crash cleanup needs an independent host supervisor. The legacy openScopedObservation system entrypoint remains unsupported; use the explicit stream/processor factory described below.

`decodeWindowsFlowEvent` accepts supported TCP or UDP transfer events through one borrowed-event ingress, selecting the protocol from the complete provider GUID before the shared version/opcode/property checks. The same safety and measurement limits apply. `decodeWindowsTcpEvent` and `decodeWindowsUdpEvent` retain strict provider selection and reject events from the other protocol without TDH property reads.

This dispatch does not start a session, broaden collection scope, or handle retransmit/lifecycle events.

Windows `openWindowsTraceConsumer(&mut controller, handler)` opens real-time delivery for the explicit controller's native name. Opening by name does not establish protection against another privileged controller replacing that session. Create and process the consumer on the caller's chosen thread; no worker/runtime or queue is started.

`process()` makes one blocking native processing call. The handler receives owned event deltas or decode/unsupported errors; true continues, false requests stop at a buffer boundary.

Keep handlers fast and perform authorization before forwarding any records. Native synthetic metadata and unsupported events can produce `Unsupported`; these are not automatically fatal.

Clone `consumer.cancellation()` for another thread and call `close()` there. Close returns closed/pending/alreadyClosed; pending means buffered callbacks may still run. Callback context and native input storage remain owned until processing returns. Early-close native errors are preserved without automatic restart.

Explicit `close()` reports native failure; Drop is best effort and does not stop the controller session. No hard deadline, forced cancellation of a blocked handler or crash cleanup is supplied.

Use independent host supervision. Handler/decoder panics are caught before unwinding across the native ABI; the panic payload is deliberately leaked once to avoid a panicking destructor. The process-wide Rust panic hook may still log that payload, so host panic/logging policy remains the caller's responsibility.

Sequence exhaustion, callback contention and synchronization failures terminate processing visibly. No event aggregation, process-start inference, complete coverage or system-scope observation support is claimed.

`observe::window::flowWindow` provides bounded, passive event-delta totals. Create one owner per collection stream/session with `flowWindow::new(capacity, processTimeBasis)`, using 1..=16384 keys. PID-only Windows streams use `None`; full PID/start evidence requires an explicit native process-time basis.

Byte/process basis labels are nonempty, at most 64 bytes, and use ASCII letters/digits/hyphens. Never feed cumulative snapshots directly or mix collection sessions into one window.

`record(event)` returns true when accounted and false when a new key is dropped at capacity; existing keys can still update. `take()` drains a `flowWindowBatch` containing event-delta totals, local capacity-drop count and process-time basis. Drains reset totals/drop counts but preserve the replay guard: event indices must increase across drains.

Dropped events also advance that guard; gaps alone do not establish native loss. Invalid metadata or arithmetic overflow leaves all window state unchanged. Drain regularly; this logical key bound is not an exact memory budget, and caller-retained batches have their own storage cost.

Grouping preserves protocol, IP family, endpoints/scopes, optional native cookie, identity evidence and byte basis. Different evidence/bases are never merged. A rollup can include repeated native socket or process lifetimes when distinguishing evidence is absent; it is not an established connection, process-instance proof or lifetime total.

Output order is unspecified and no timestamps/rates are invented. Native provider/decoder losses remain separate from local capacity drops. Raw fields remain sensitive even though nested Debug output redacts flow identifiers.

`trafficSession::readFlowData(sampleIndex, limit)` returns a typed `flowReadout`. `cumulative` contains the existing snapshot/context/loss fields; `eventWindow` contains drained event deltas and an optional provider-loss report. Missing loss reporting is `None`, not zero.

Keep these measurement modes distinct: cumulative samples require a suitable baseline, while drained deltas must not be differenced again. The Linux session currently delegates to its existing cumulative query with unchanged bounds/errors; `readFlows` remains compatible.

Windows streams opened by openObservationStream now return event-window readouts; unsupported session scopes/providers still return `Unsupported`. The result model does not imply native platform parity.

`flowWindow::takeLimited(limit)` drains at most 1..=16384 keys and keeps the unreturned rows. `flowWindowBatch::remainingRecords` reports how many keys remained when the drain completed; full `take()` reports zero. Capacity-drop counts reset only on a successful drain, while the stream replay guard remains.

Invalid limits leave state unchanged. Repeated limited reads are not a frozen snapshot if producers continue between reads; ordering and fairness under continuous insertion are not guaranteed. A caller requiring one complete bounded view should use full `take()`. Adding `remainingRecords` requires updating any external batch struct literals.

`windowsTraceController::stopWithStatus()` preserves the native stop-time counters/properties returned by ControlTrace. It returns `Some(status)` when this call stops the owned session, and `None` for an already-stopped controller; absence never means zero loss. Native failure still retains ownership for explicit retry.

Existing `stop()` delegates and keeps its unit-returning interface. Stop-time statistics do not prove consumer callbacks have quiesced or all events were decoded. Native runtime validation of these fields remains pending.

Windows consumer completion now reports `unsupportedEvents` and `decodeFailures` alongside `eventsDelivered`. Only Unsupported errors without a native code count as unsupported headers; native failures (including native ERROR_NOT_SUPPORTED) count as decode failures and still reach the handler unchanged.

Counts cover this consumer processing run, not native ETW losses or window capacity drops. No error messages or event payloads are retained by these counters. External `windowsTraceCompletion` struct literals must include the two new fields.

`windowsTraceCompletion::lossReport(&status)` returns the shared `providerLosses::windowsEtw` representation without summing different units. Supply status from the same owned controller session, preferably the final `stopWithStatus` result after processing returns. This association is caller-checked, not validated by the method.

Native counters cover the session; decode counts cover this consumer run and may have a shorter interval. Native u32 counters widen exactly without detecting earlier wrap/reset. Missing status must remain unavailable rather than being replaced with zeros. This conversion does not enable unified Windows system sessions.

A cloned `windowsTraceCancellation` also exposes `readDecodeCounts()` for point-in-time delivered/unsupported/failure counts while another thread processes events. It returns `WouldBlock` during an active callback rather than waiting or stopping delivery; retry later. These counts do not prove liveness, successful completion or absence of callback failures.

Tokens retain callback state and captured handler resources until their last clone is dropped, even after delivery closes. No payloads or error strings are added to the snapshot.

`windowsDecodeCounts::lossReport(&status)` also produces the shared Windows loss report before processing completes. Read decoder counts through the control token and pair them with a successful query of the same owned controller. The two snapshots are not atomic; neither implies liveness or completion.

Preserve a failed/unavailable read as an error or absence rather than substituting zero. Completion and live snapshots use the same conversion.

Windows `openWindowsFlowConsumer(&mut controller, capacity)` returns an explicitly processed consumer and a `windowsFlowReader`. It connects the existing native decoder to a shared bounded flow window; capacity is 1..=16384 keys and process-start timing remains unknown. Call `consumer.process()` on the chosen caller thread; move the reader to an authorized host thread if concurrent reads are needed. No worker, controller creation or elevation is implicit.

`reader.readFlows(limit)` drains at most 1..=16384 keys into the shared `flowWindowBatch`. Existing keys still update at capacity; new-key drops are counted separately in the batch. Busy reads return WouldBlock without draining. Unsupported headers are skipped; native decoder failures (including native ERROR_NOT_SUPPORTED), aggregation errors and poisoned state stop collection and deny subsequent reads.

Native error codes are retained; non-native errors retain their kind with a fixed message. Native/decoder loss reports remain available through the consumer control token and matching controller status.

Reads after delivery closes may drain retained data and do not establish liveness or complete coverage. Callers must supervise consumer completion and authorize access to this system-wide evidence. The collector callback may briefly wait for a bounded reader drain; it has no hard scheduling deadline.

Stop/close ownership, independent crash supervision and native Windows qualification remain as documented for the low-level consumer. The common openObservationStream factory supports Windows system scope with explicit caller-run processing.

`windowsFlowReader::readFlowData(&mut controller, limit)` now returns the same `flowReadout::eventWindow` variant used by the shared query contract, with measured `providerLosses::windowsEtw`. It accepts only the Rust controller instance that created the reader. Invalid bounds, mismatched controllers, failed native status/count reads, busy state and buffer failures return before draining records.

Native status, decoder counts and window records are sequential snapshots, not an atomic observation. The controller must still be running for this query; use plain `readFlows` to drain retained data after stopping it.

The controller binding prevents accidental pairing with another Rust controller; it is not an authorization token or protection against privileged native session replacement. The reader retains its control token/callback resources until dropped. The consumer still requires explicit processing/supervision, and the common stream factory requires explicit caller-run processing.

`windowsTraceCancellation::readPhase()` reads processing state without waiting for a callback: `notStarted`, `processing`, `finished` or `failed`. Processing begins just before ProcessTrace; finished/failed is published after native processing and callback completion checks return. Preflight/repeated-call errors do not replace the established phase.

A consumer closed before processing still reports notStarted. A close acknowledgement does not imply finished; blocked native processing/handlers can remain processing and require host supervision. Finished means process() returned success, not complete coverage, zero losses or a healthy aggregation buffer; inspect the result, loss counters and reader errors separately. Phase snapshots contain no traffic data.

Bound Windows flow readers now check processing phase before draining: a published failed phase returns BrokenPipe from both readFlows and readFlowData. The original native/callback error remains on the process() result; the reader does not invent a replacement native error code. Successful completion still permits a final retained-data drain.

This is a point-in-time failure guard, not an atomic liveness guarantee, and diagnostic count snapshots remain readable after failure.

## Common observation streams

`openObservationStream(scope)` returns `(trafficSession, Option<trafficProcessor>)` without starting a thread or runtime. Linux cgroup scope uses the existing eight-hook collector and returns no processor.

Windows system scope creates the owned bounded ETW query session and returns a processor that the host must run with `processor.process()` on its chosen, authorized thread. Other scope/OS combinations remain Unsupported; requests are never broadened. The legacy openObservation/openScopedObservation behavior remains compatible, including Unsupported for legacy system-scope calls.

The query session exposes the common `readFlowData(sampleIndex, limit)` and `readLosses()` methods. Linux readouts remain cumulative. Windows readouts contain drained event deltas, measured native/decoder losses and local capacity-drop counts, using a 16384-key window.

Windows preserves collector event indices and ignores the caller sampleIndex; PID evidence remains PID-only, with no invented start time/cookie/clock. Counter snapshots and requested-peer queries remain Unsupported on Windows. Limits remain 1..=16384. Compiled capability discovery now includes Windows traffic observation; this does not probe permissions or qualify native runtime behavior.

To process on a worker, create the stream on that worker under the intended effective OS identity, send the query session to the host, then run the processor there.

Windows query ownership is Send; the native processor stays on its creating thread. No unsafe thread-transfer implementation, implicit elevation, authorization policy, reconnect or installation is added. The host must authorize readers before exposing system-wide traffic.

`session.stopProcessing()` requests Windows delivery close; acknowledgement may precede callback quiescence. Wait for/supervise the processing result, read final data/losses, then close the query session to release its owned controller. Dropping either side performs best-effort cleanup, not a hard deadline or crash-cleanup guarantee.

Linux has no caller-run processor, so stopProcessing returns Unsupported; close or drop its session to detach. Native calls or blocked processing may still require independent host supervision. Explicit native stop-time statistics remain available through the separate low-level controller API.

Query/count/status snapshots remain non-atomic, errors must remain visible, and native Windows execution is pending.

`trafficSession::close(self)` consumes the query session. Windows attempts delivery close and owned controller stop even if either action fails, returning the first error with its native code where supplied. Exclusive cleanup recovers a poisoned query lock only to release its owner; normal queries still reject poison.

Drop remains a best-effort fallback/retry. Linux releases its owned handles through existing RAII; this has no separate native stop acknowledgement. Read needed final data before consuming the session. Close does not join the processor, supply a hard deadline, prove callback quiescence, return stop-time statistics or verify crash cleanup. Shared Arc owners must be released before consuming the session.

`trafficSession::closeWithLosses(self)` preserves available native stop-time losses while consuming query ownership. Windows stops the owned source and combines its returned counters with a decoder snapshot; process/join the processor first if final decoder counts are required. Successful cleanup may precede callback quiescence otherwise, and a busy/failed counter snapshot remains an error even after native stop succeeds.

Linux returns None because its RAII release supplies no separate native stop-time report; use readLosses before closing for its ordinary snapshot. None is unavailable, never zero. Basic close() remains compatible and does not require a decoder snapshot. Both routes attempt Windows delivery/source cleanup and preserve the first cleanup error; Drop stays the fallback.

Native counter widths/wrap, different intervals and independent cleanup verification limits remain unchanged.

macOS process-socket scans count only explicit unsupported-descriptor classifications without a native error code as unclassified. A native error classified by Rust as Unsupported remains a query error with its native code; it is not converted into a successful partial/empty scan. Existing per-process lifetime/deadline/churn checks remain unchanged.

This correction does not add a macOS global socket-table or traffic provider.

## Legacy JSON accounting

Enable `legacyAccounting` when a consumer uses `observationCore` or its JSON outputs. Run the synthetic example from the SDK checkout:

```sh
cargo run --locked --features legacyAccounting --example usage
```

The opt-in legacyAccounting example feeds two cumulative counter samples into `observationCore`, which produces a 20-byte sent delta and a 40-byte received delta. Those values are synthetic, not device traffic.

### Legacy accounting API

- `measurementContext`: supplies the byte measurement basis and native process-time basis.
- `counterSample`: one cumulative counter sample with counter identity and ownership evidence.
- `observationCore::new`: creates an isolated collector session.
- `ingest`: validates sample progression and produces a usage delta when consecutive evidence exists.
- `completeSample`: records native collector loss diagnostics.
- `getStatus`, `listProcesses`, `queryUsage`, `snapshot`: read the bounded current window.
- `stop`: marks stopped or failed collection.

The first sample and counter resets establish baselines and produce no measured usage. Conflicting duplicates and ownership changes without shared evidence are rejected. Gaps remain visible; absent evidence is not converted into zero traffic. The engine keeps up to 16,384 counters/processes and 4,096 observations; older observations are evicted and reported as partial retention.

The current interface preserves the existing v0 names and JSON-shaped outputs for compatibility. `socketCookie` means the adapter's counter-instance identity within its session; the first implemented input path uses Linux socket cookies. `processStartedNs` must be interpreted using `processTimeBasis`; it is not a universal wall-clock timestamp.

`observed` ownership means evidence supplied by the adapter, not a guarantee of exclusive ownership. Adapters remain responsible for native evidence and input-schema validation. The broader cross-platform contract is not yet stable.
