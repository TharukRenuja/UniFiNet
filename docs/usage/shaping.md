# Queues, shaping, and quotas

[Usage index](../usage.md)

## On this page

- [Inspect queues](#queue-discipline-inventory)
- [Configure queues](#linux-token-bucket-shaping)
- [Quotas](#linux-endpoint-quotas)
- [Pacing](#bounded-packet-pacing)

## Queue-discipline inventory

Feature `queueInfo` adds `system::queues::listQueueDisciplines(timeout, maxRecords)` on Linux. It reads qdisc identities from the caller's current network namespace without configuration, probes or elevation. Rows preserve interface index, raw native family/handle/parent/info, optional kind and unmodeled attribute IDs.

Handle/parent are native identifiers, not persistent lifetime handles. Kind-specific options/statistics are deliberately unparsed: a record cannot establish effective bandwidth, latency, ownership, process policy or complete shaping configuration. Classes/filters/actions/offload state are outside this query.

Missing kind stays absent; unknown kinds are preserved. IDs exclude native NLA flag bits.

Bounds:positive checked deadline,1..=16384 output rows,1 MiB datagram/16 MiB aggregate native dump,128 byte kind text/256unmodeled attributes per row. Truncation means incomplete snapshot, not absence. Queries can race with configuration/interface churn. Native dump interruptions/errors fail the query.

Windows/macOS currently return Unsupported; Windows qWAVE is socket-flow QoS and is not represented as a global Linux-like qdisc inventory. `cargo run --features queueInfo --example queues` prints counts only.

## Linux token-bucket shaping

Feature `queueControl` exports `control::queues::{tbfRequest, createTokenBucket, removeTokenBucket}`. Requests use explicit current-namespace interface index, nonzero major-only handle, rateBytesPerSecond (1..=1e12), positive burstBytes and backlogBytes >= burstBytes. Creation uses CREATE|EXCL without REPLACE, refusing explicit nonzero root policies; it may replace implicit handle-zero defaults.

Requires native privilege and kernel TBF support. Ethernet link-layer accounting is selected; no peak rate, overhead/ATM adjustment, ingress shaping or per-process quota is implemented. Successful ACK is configuration acceptance, not measured effective throughput.

Policy persists after process exit. Remove explicitly while you control the interface lifecycle; removal matches index/handle/kind but is not a retained lifetime token and cannot protect against privileged replacement/reuse. No automatic Drop deletion, stale-tree rollback, elevation or retry.

Calls share existing checked native ACK/deadline handling; failures may follow a submitted/applied change and retain networkChangeError details. Windows/macOS return Unsupported.

Windows `queueControl` exports `shapeWindowsUdp(&connectedUdpSocket, rateBitsPerSecond)`. This is application-socket outgoing IP rate shaping, including headers, not Linux-like interface shaping or other processes' traffic. Rate1..=8e12bits/second; best-effort nonadaptive qWAVE ShapeOnly. Retains socket borrow and private QoS handle; do not reconnect/change destination while active.

Native service/policy/availability errors propagate; no pacing fallback,elevation or explicit service-control call. Native APIs may involve the OS service and block.

Call `finish()` to observe cleanup failure; successful close removes the owned handle's flows. Failed finish retains the handle for a later attempt; Drop makes a best-effort cleanup attempt and cannot report failure. Setup errors carry `windowsShapingError` nativeCode/cleanupCode; cleanup failure leaves uncertainty even if Drop later retries.

No hard deadline or measured rate guarantee. Windows source/tests link here; native qWAVE execution remains pending. `tests/native/qos.ps1 -AllowLocalFlow` checks a local UDP lifecycle; localhost may be unsupported by the native provider,which is a failed gate,not a reason to silently skip or enable services. This gate does not measure rate accuracy.

macOS shaping remains unimplemented. `sh tests/native/shaping.sh` is a read-only preflight for a native Mac: it reports OS/architecture, fixed-path tool availability and whether the installed public SDK exposes required dummynet declarations. It compiles only, without defining private macros.

It does not invoke pfctl/dnctl, read rules/endpoints, configure pipes or claim enforcement. Exit2 means wrong OS,3 missing SDK tool,4 unavailable declarations; other tool errors propagate. Save its output for native adapter planning. Availability does not prove stable ABI, privileges, traffic selection or rate accuracy.

Windows `shapeWindowsTcp(&connectedTcpStream, rateBitsPerSecond)` now shares the same qWAVE setup/cleanup path with UDP. Both return `windowsSocketShaper`; the original `windowsUdpShaper` name remains a type alias for compatibility. The guard retains an actual borrowed socket, does not own/close the stream and must be explicitly finished to observe cleanup failures.

TCP retransmissions and IP headers are native accounting, not application payload bytes. Native QoS script now includes separate UDP and TCP lifecycle gates; neither has executed here. This adds socket coverage, not process-wide policy or measured Windows rate accuracy.

The Windows QoS native script first runs native-field and fault-injected cleanup checks: failed close retains its handle and error, a successful retry clears it, and repeated finish/Drop does not close again. These tests compile here but await execution on Windows; they do not simulate every setup/service/driver failure.

## Linux endpoint quotas

With `firewall`, `endpointBlocker::replaceQuotas(&[endpointQuota])` replaces that controller's entire policy with independent outbound exact-IP/protocol/port packet-byte budgets. Max256unique selectors; positive budget<=i64::MAX; ports1..65535. Validation leaves existing policy intact. Successful replacement resets every anonymous quota; switching back to block rules removes quotas.

Empty replacement clears this controller's rules. Linux only; Windows/macOS return Unsupported.

This counts native packet lengths across processes in the creating network namespace, not delivered payload or billing bytes. Matching dropped attempts also count. Exact-threshold behavior is native/kernel-dependent: this host allowed two100byte IPv4 UDP payloads at a256byte budget (128nativebytes each),then blocked subsequent traffic.

Retransmissions,offloads and fragmentation need broader qualification. No per-process/monthly/history/reboot persistence or shared multi-endpoint budget is claimed.

Controller close/process loss/native batch failure releases the owned transient policy: fail open. Privileged actors can alter native rules. Validation errors preserve policy; native failures close the controller. Native isolated test checks IPv4/IPv6 UDP boundaries,blocked retries,unrelated destination-port isolation,invalid-input preservation,replacement reset and Drop cleanup.

The isolated proof also kills and reaps a quota-owning child and verifies traffic resumes. Established IPv4/IPv6 TCP payload blocking and retransmission recovery after cleanup also pass. Exact TCP budget accounting,concurrency and native batch-failure quota cases remain pending. Test requires explicit fresh mapped-user/network namespace markers; never run it in the host namespace.

## Linux quota consumption

With `firewall`, `endpointBlocker::listQuotas()` returns `quotaUsage { endpoint, budgetBytes, usedBytes }` for the controller's installed endpoint quotas, in installation order. The counters use the native packet-length basis, including headers, rather than application payload. An initial empty controller or a successfully cleared quota policy returns an empty list.

Call after `replaceQuotas`; a nonempty block/UID/cgroup policy is a different policy mode and does not have quota readback. Successful replacements reset quota counters. Invalid replacement requests preserve the previous quota and consumption.

The Linux adapter queries its own retained native context and network namespace, verifies table/chain identity, rule selectors, budgets and verdicts, and rejects mismatches. It recognizes the tested nftables JSON normalization and checked scaled units. Unsupported or malformed output fails explicitly.

Read errors do not close the controller or release its existing blocks; native replacement failures retain their documented fail-open cleanup semantics. These snapshots are not simultaneous atomic observations of every counter, billing records, durable state, or evidence of process ownership.

The readback copy is bounded to1MiB after libnftables has already allocated native output. No hard native-call deadline or total native memory bound is promised. Windows/macOS return Unsupported. Coordinated persistent quota recovery still requires lifecycle design; quota records and encrypted storage are separate from the existing flow-policy recovery records, which contain block policies only.

`control::quotaRecord::quotaCheckpoint` provides a bounded versioned binary evidence record for up to256 quota rows (at most9,236 bytes). It preserves revision, endpoint family/protocol/port, budget, observed consumption and an explicit continuity assertion. Debug output omits endpoints and usage.

`remainingAllowance` returns unknown through a gap and saturates at zero after consumption exceeds the budget. A caller assertion of continuity is not independently verified: establish the same scope/measurement epoch and separately trust the revision before using the arithmetic.

Raw encode/decode quota records are sensitive and unauthenticated. Do not persist those bytes openly or treat decoded data as authorized. Use the optional authenticated envelopes and private quota files described below for protected evidence storage. The existing flow-policy file/codec is a different format. Coordinated native quota recovery remains unfinished.

Apple explicitly documents PF as not a supported product API in [TN3165](https://developer.apple.com/documentation/technotes/tn3165-packet-filter-is-not-api) and advises products distributed to a wide audience to migrate to Network Extension. The explicit `dnctl` pipe helpers are administrator tool integration with native compatibility limits; they do not establish Apple-supported managed product shaping.

Any future PF anchor backend must be labeled accordingly and must verify a reachable parent attachment, pre-existing enabled state and exclusive host-owned scope. It must never globally enable/disable or flush PF as cleanup.

On the verified Linux provider, quota `usedBytes` saturates at `budgetBytes` after exhaustion. It cannot quantify attempted/dropped traffic beyond that cap or overshoot. Querying a nonempty block/UID/cgroup policy returns InvalidInput (wrong policy mode), distinct from malformed native output.

Mutation commands do not copy readback output, so a readback-copy validation failure cannot turn a successful install into fail-open cleanup.

## Protected quota evidence

With `policySeal`, `quotaCheckpoint::seal/openSealed` uses authenticated AES-256-GCM envelopes with OS-random96-bit nonces and a distinct quota domain (`UNFZ`). The legacy flow-policy `UNFS` format remains compatible. Supply a dedicated uniformly random32-byte key and an explicit1..4096-byte authority/scope binding; the host owns key custody, rotation and lifecycle.

Encoded/decrypted intermediate plaintext is zeroized, while caller keys and returned live records have their own lifetimes. Authentication establishes neither freshness nor accounting continuity.

With `policyStore`, `control::quotaStorage::openQuotaFile` opens a separate existing private directory. `replace` encrypts evidence and publishes it through the existing protected native file layer. `read(key,binding,trustedRevision)` requires an exact independently trusted nonzero revision and preserves gap evidence.

The same directory cannot host simultaneous flow/quota writers: both retain the same lock/pending/policy filenames. Flow files keep their original49..5681-byte bounds; quota files accept53..9269-byte encrypted records. Filesystem permissions, link checks, credential checks, writer locking and ambiguous-write error rules match private flow storage. Windows directory/power-loss durability remains unproven.

This store creates no directories, saves no key, advances no trusted anchor and installs no native quota. Replacement does not enforce same-revision counter monotonicity; the host must authorize/serialize checkpoint revisions and accounting epochs. An authenticated stale or discontinuous snapshot must never grant a new allowance automatically.

Native Windows/macOS permission and crash behavior still require qualification.

## Packet quota accounting

Enable `packetQuota` for `control::packetQuota::packetQuotaState`, a synchronized process-local budget state for complete raw IPv4/IPv6 packets. Publish an authorized nonzero revision and up to 256 unique TCP/UDP destination quotas. Concurrent `decide(Some(flowDirection::outbound), bytes)` calls reserve the entire IP packet only when sufficient allowance remains; exact equality passes.

Inbound and unselected valid packets do not consume allowance. Usage describes reserved IP bytes, not payload, successful delivery, dropped attempts or physical wire bytes.

Inactive state, unknown direction, malformed or unsupported records and fragments drop. Packet records must contain exactly the declared IP length. TCP/UDP and matching-family ICMP are supported; checksums are not verified. This conservative behavior also rejects unsupported inbound traffic.

The state retains no packet contents. Empty published quotas permit supported valid packets; `stop` or `revoke` invalidates allowance instead. Repeated/stale publication cannot reset consumption, and a stopped state requires a newer authorized revision.

This component alone installs no filter. Recreating its process loses the revision barrier: the host must establish trusted restart authority and accounting continuity before authorizing fresh budgets. It does not automatically resume from quota evidence files or make Linux and Apple packet counters equivalent.

## macOS packet provider

With `macosPacket` on macOS, `control::registerMacosPacketProvider(revision, quotas)` registers `unifinetPacketQuotaProvider`, a separate `NEFilterPacketProvider` subclass. Call `startMacosPacketExtension` once on the main thread, then keep the native run loop alive. The returned controller supports authorized publication, revocation and usage snapshots. Socket and packet provider modes cannot both register in one process.

The host must supply a correctly signed, entitled system-extension bundle with the `NEProviderClasses` filter-packet entry and explicitly approved packet-filter configuration. Registration performs no installation, preference change, activation or approval. The existing socket-filter preference API deliberately rejects packet configurations; it cannot configure this provider.

Managed packet preference delivery is available through the explicit API below. Do not deploy this source-only integration as a finished product before the SDK and signed native lifecycle gates pass.

The callback borrows packet memory only during the call and returns Allow or Drop. By default it does not retain payload or schedule delayed packets; optional direct pacing is described below. It does not attribute packets to processes. Retired callbacks cannot debit a replacement provider's budgets.

Native stop invalidates allowance; startup after that requires an explicitly newer publication to allow traffic. A process restart still needs independently trusted authority and continuity; the provider does not recover a fresh budget automatically. Fail-closed callback behavior applies while the provider receives packets, not an OS-wide guarantee after extension termination.

## Managed macOS packet quotas

`control::packetPolicy::packetQuotaUpdate` is an immutable validated publication or revocation. Its bounded `UNFP` encoding contains quota instructions, not usage evidence or authentication. An empty publication allows supported traffic with no selected quotas; revocation removes allowance and makes callback decisions drop.

Never place these sensitive instruction bytes in public logs or mistake their revision for independently trusted freshness.

An approved macOS host uses `control::packetFilter::requestMacosPacketChange` with `macosPacketChange`. Configure the exact packet-provider bundle with `enabled: false`, wait for successful completion, publish an authorized `packetQuotaUpdate`, wait for completion, then explicitly enable it.

Each request reloads current preferences and rejects socket, foreign and ambiguous configurations. Requests share serialization with socket filter changes; concurrent wrapper requests return WouldBlock. Native approval may be required. Completion acknowledges preference save/remove only, without proving provider readiness or enforcement; keep the main run loop alive. Unknown native completion must be supervised rather than blindly retried.

In the signed extension process, call `registerMacosManagedPacketProvider(expectedProvider, revisionFloor)` instead of direct registration, then `startMacosPacketExtension`. The bundle identity must match. Obtain the nonzero restart floor independently from the host's trusted authority; zero is only an explicit initial bootstrap.

The initial publication must be newer than that floor. The provider reads the bounded `org.unifinet.packetQuotaPolicy` NSData field in packet-only configuration and observes configuration updates. Identical active deliveries preserve consumed allowance. Missing, malformed, stale or conflicting policy invalidates allowance; recovery requires an explicitly newer publication.

Native stop clears policy availability while retaining the revision barrier in the process. Managed controllers reject direct publish/revoke calls.

Provider startup with no usable publication fails; it does not retain an observer indefinitely waiting for a host to fix configuration. The host must coordinate a newer policy and a native provider restart after failed startup. Process termination still loses the in-memory watermark/counters, so trusted restart authority and durable quota continuity are separate requirements.

Preference bytes are not encrypted. Signed native runtime qualification is still required.

## Bounded packet pacing

`packetPacing` enables `control::packetPacing::packetPacing<T>`, a clock-driven queue of owned items. Supply a byte rate, maximum packet count, maximum retained bytes and maximum residence. Hard limits are 1 TiB/s, 4096 packets, 64 MiB and 60 seconds; all values must be positive. The queue preallocates its packet slots.

Admission errors return ownership, and Debug omits the item. Service intervals use integer nanosecond rounding, with no initial or late-timer catch-up burst.

Call `nextDeadline` after every admission or removal, then `popReady` using a monotonic Instant. Send only `ready` items; drop `expired` items. Returned enqueue times are estimates that can move after timer delays, so never release from an old per-item timestamp. A caller-owned lock must span `canEnqueue`, native retention and `enqueue`.

`clear` drops pending items while retaining limits and the clock barrier; it does not revive a stopped queue. `stop` permanently closes that instance. Actual native delivery and timer precision are outside this pure scheduler.

With `macosPacket`, a directly registered `macosPacketController` can explicitly `configurePacing(rateBytesPerSecond, maxPackets, maxBytes, maxDelay)` or `disablePacing`. This applies one aggregate rate to all quota-allowed packets, including inbound and unselected endpoints. Managed controllers reject direct pacing changes; deliver rate settings in a newer managed policy instead.

Quota accounting reserves bytes before pacing admission, so queue drops, expirations and reconfiguration do not refund quota.

The native handler delays the current packet within the callback and keeps only its thread-safe NEPacket in the bounded controller queue. One main-queue timer drives releases. Stop, revocation, successful policy replacement or pacing reconfiguration discards pending packets; stale generations never allow them.

Native calls already submitted before stop cannot be recalled. Packet callback contention conservatively drops instead of blocking on state held by a release callback.

Keep the native main run loop running. Residence is a release eligibility limit, not a hard wall-clock memory destruction deadline when that loop stalls; packet/byte bounds still apply, and expired items drop when work resumes. One uncancellable old timer is retained across resets to avoid unbounded stale jobs.

A replacement provider or policy can conservatively wait for that job; the callback then rearms the current owner without releasing an old generation or clearing the new queue. This source integration is not measured physical-link shaping and still needs signed native rate/lifecycle qualification.

## Managed rate policies

Create `control::packetPolicy::packetRate::new(rateBytesPerSecond, maxPackets, maxBytes, maxDelay)`, then `packetQuotaUpdate::publishPaced(revision, quotas, rate)`. Deliver it through the existing `macosPacketChange::publishPolicy` request. These immutable settings use the same hard bounds as the shared scheduler.

Paced instructions encode as bounded `UNFP` v2 (52..7220 bytes); quota-only publications and revocations retain their exact v1 encoding and remain readable.

The managed provider prepares the bounded queue before granting new quota allowance, then installs both while holding its policy and delay locks. Allocation/preparation failure invalidates allowance rather than granting a partly configured policy. Identical active delivery preserves the queue and consumption.

A same-revision change between paced and quota-only records is a conflicting policy and denies traffic; a newer quota-only publication explicitly removes pacing. Revocation and malformed/stale delivery drop queued ownership. None of these records supplies authentication, a trusted restart floor or durable quota continuity.

## Write-ahead quota reservations

`control::quotaLedger` separates reserved authority from observed usage. Explicitly initialize a nonzero accounting epoch, revision and fixed endpoint budgets. `reserve` permanently deducts an allowance and returns a complete replacement lease, including zero allowances for other tracked endpoints.

Unused reservations are never refunded after replacement or a crash. Ledger encoding is bounded UNFL; `policySeal` supplies separate authenticated UNFW envelopes. Usage checkpoints retain their existing format and meaning.

With `policyStore`, `ledgerStorage::openLedgerFile` opens an existing private directory using the same checked ownership, permissions and exclusive locking as policy storage.

Use separate committed and staged directories and distinct authenticated bindings. `quotaRecovery::commitQuotaReservation` stages, invokes the host's durable compare-and-swap authority, promotes the committed ledger, then calls the grant closure once.

Errors retain the attempted phase and may follow completed effects. Never blindly retry a grant or refund it. `recoverQuotaLedger` authenticates both present files and selects only the exact independently trusted epoch/revision; it returns spent reservations, never a recovered lease.

Use `promoteQuotaLedger` to promote exact anchored staging before another reservation. It never grants a lease or advances authority and avoids rewriting an already matching committed record. It does not clean up unresolved pending files; those still require explicit reconciliation.

The host must serialize both files, the trusted authority and every native writer; revoke and acknowledge retirement of the previous native scope before reserving another lease. Bind authority to the epoch, endpoint scope, direction, measurement basis and backend. Restart never authorizes a fresh epoch.

A missing/corrupt record denies recovery. Windows power-loss directory durability remains unproven.

`packetQuotaState::forLedger(epoch, revisionFloor)` starts inactive and accepts only strictly newer matching-epoch leases through `publishLease`; ordinary fresh-budget publication is rejected. Zero allowances remain selected and deny traffic. Lease usage rows can contain zero budgets and must not be treated as ordinary quotaCheckpoint evidence.

On macOS, `registerMacosReservedPacketProvider` supplies this inactive receiver; its direct controller can receive the newly committed lease. Signed native execution, production anchor custody, and Linux/Windows zero-allowance lease installation remain unfinished.

Linux `endpointBlocker::replaceLease` installs a complete newly committed lease in one owned-table batch: positive allowances use native quotas and zero allowances remain unconditional endpoint drops. The raw installer does not validate durable epoch/revision authority; use only after acknowledged retirement and a successful reservation commit.

Replaying it resets native counters. Native batch failure closes the transient controller (fail open); listQuotas rejects this mixed lease mode. Rule construction and isolated IPv4/IPv6 UDP lease allowance, zero-selector denial, oversized-packet denial and clear-policy restoration passed on the current Linux host.

Lease-owner forced termination also restored traffic in the isolated IPv4/IPv6 proof. This confirms transient fail-open cleanup, not enforcement during an outage; durable-authority integration remains pending. Windows lease installation remains Unsupported.

For Linux host integration, prefer `control::lease::createReservedBlocker(&trustedLedger)` over the raw installer. It initially blocks every ledger selector and pins epoch, revision, selector order and remaining reservation budget. Call `quiesce` before committing a replacement, then use `installLease` only as the successful reservation coordinator grant callback.

Active replacement, wrong epoch/selectors, stale revision and cumulative over-allocation are rejected. Native submission permanently spends the local revision/allowance even if it errors; quiescing never refunds. This local guard does not authenticate the initial ledger or replace durable authority; process death still removes transient rules.

IPv4/IPv6 isolated live proof covers the guard and replay/depletion barriers. Other OSes return Unsupported for this receiver.

`capabilities::getCompiledCapability(controlOperation::reservedLease)` reports the guarded native lease receiver separately: firewall feature disabled, Linux namespace implementation compiled, or backend not implemented. This compile-time result performs no native operation and proves neither authorization nor durable authority custody.

The new controlOperation variant is appended to preserve existing discriminant order; exhaustive downstream matches must account for it. macOS packet-provider reservation support is a separate extension API, not this endpointBlocker-based receiver.

Prefer `packetQuotaState::fromLedger(&trustedLedger)` when the full current ledger is available. In addition to epoch/revision, it pins selector order and the initially unreserved remainder, requires stop/revoke before replacement, and never refunds a lease. Mac hosts can register the same guard through `registerMacosLedgerPacketProvider`; retire the current lease with controller revocation before granting a newly committed lease.

The older epoch/revision-only constructors retain their narrower contract and require the host to enforce selector/depletion constraints. Nine portable packet tests pass; the new macOS entry point cross-compiles but signed execution remains pending.

Reservation recovery also compares both authenticated slot histories within an epoch: selector order and budgets must remain fixed, and reserved totals cannot decrease as revisions increase. Inconsistent proposals deny recovery even when the other slot matches the anchor. Consistent revision gaps remain allowed.

Changing a budget/scope requires a separately authorized epoch transition; this check cannot establish missing history or replace independent trusted authority.

## Explicit Windows packet driver probe

The optional `windowsPacket` feature exports `diagnostics::driver::probeWindowsPacketDriver(trustedDll)`. It loads the supplied trusted local drive path, resolves the WinDivert 2.x diagnostic functions, opens NETWORK with the fixed `false` filter and NO_INSTALL, reads driver major/minor and closes its handle.

It captures no packets. Non-Windows returns Unsupported; unsupported major versions and native failures propagate. This is a driver probe, not a Windows quota backend.

DLL loading executes native code. The host must authorize the operation and verify custody/signatures of the DLL, its directory/dependencies and the installed driver; do not pass untrusted IPC/UI paths through this API. The wrapper rejects remote, relative, device, stream and ambiguous dot/trailing-space path forms, bounds UTF16 input, restricts dependency search and rejects thread impersonation.

It does not verify signatures, install/elevate or supply a hard native deadline. NO_INSTALL rejects missing installed drivers; it is not a promise that probing an existing driver has no service/runtime effects. Native Windows execution remains pending.

`probeWindowsPacketCancellation(trustedDll, wait)` explicitly tests a false-filter overlapped receive, timeout, cancel request and completion acknowledgement. Wait is positive and at most60s. Packet/address/OVERLAPPED storage remains owned through completion; cleanup requests cancellation and drains before dropping buffers, event or session.

Only ERROR_OPERATION_ABORTED after drain counts as successful cancellation proof. Native cancellation can stall beyond the requested wait, including cleanup; this is not a hard-deadline API.

Use only a trusted matching WinDivert2.x DLL/driver and an independently supervised native test environment. It still performs no packet enforcement.

## Windows outbound packet quotas

With `windowsPacket`, `control::windowsPacket::openWindowsPacketQuota(trustedDll, revision, rules)` opens an explicit WinDivert2 NETWORK worker for all outbound traffic. `openWindowsLedgerQuota(trustedDll, ledger)` instead starts with the shared trusted-ledger receiver; install only a freshly committed `quotaLease`, and revoke/retire before replacing it.

The host supplies durable authority and serializes native scope ownership. Ordinary publication cannot bypass the ledger receiver. `capabilities::controlOperation::packetDriverQuota` identifies compiled source support, not installed-driver availability or authorization.

Create and continuously pump the worker on its owning thread with `processNext(receiveWait)`. Each call reports idle, dropped with cause, or reinjection acknowledgement. The wait must be positive and at most60s; cancellation completion and synchronous native send may finish later. No background pump, automatic retry, driver installation or elevation is provided.

Use the trusted DLL requirements above and the [native script guidance](../check.md#native-script-effects) before deployment.

Selected TCP/UDP destinations consume complete raw-IP packet bytes before injection; zero allowances remain denied. Unselected valid TCP/UDP and supported ICMP follow the shared packet engine. Unsupported or malformed packets/fragments, inconsistent native metadata, sniffed/impostor packets and late receive results drop conservatively.

Loopback is included; this is not per-process policy. Packet/address checksum metadata is preserved during unmodified reinjection. Usage includes bytes reserved before failed sends and is not delivered/wire billing; never refund uncertain native effects.

Receive buffers remain alive through cancellation completion and payload bytes are wiped after each completed step. Driver queues have128-packet,1 MiB and1000ms bounds. Native receive/send errors close the scope, which can fail open; close is not persistent enforcement, and queue overflow can drop packets.

A stalled worker or debugger can stall its own control traffic. Native Windows execution, signature/deployment qualification, offload/fragment behavior and coexistence remain unverified.

For explicit scope handoff, first stop the pump, read `usage()`, then consume the worker with `close()`. Success acknowledges that native close returned successfully; Drop alone cannot report cleanup errors. A worker already closed by an earlier native error returns BrokenPipe rather than a fresh closure acknowledgement.

Failed closure remains uncertain and does not authorize replacement or a repeated grant. Closing releases transient enforcement and may drop queued packets; it never refunds quota.

`windowsPacketQuota::quiesce()` retires the current allowance while retaining the native capture handle and shared revision/depletion barriers. Read usage first, stop any outstanding host publication, and continue pumping so inactive traffic is explicitly dropped. This drops all captured outbound traffic, including unrelated/control traffic, until a fresh policy or strictly newer committed lease activates the worker.

It does not flush/generation-tag already queued driver packets; fresh allowances apply when packets are processed, not when queued. A restart still needs independently trusted current ledger authority.

## Queue counters and fair queuing

`queueInfo` snapshots now expose optional `queueDiscipline.counters` from Linux `TCA_STATS2/TCA_STATS_QUEUE`: queued packets, backlog bytes, dropped packets, requeues and overlimits. Missing counters remain `None`; native 32-bit counters can wrap or reset and do not establish accounting continuity or measured rate.

Other statistics remain listed as unmodeled attributes. Consumers constructing `queueDiscipline` literals must supply `counters: None` when unreported.

With `queueControl`, `control::queues::createFairQueue(timeout, fairQueueRequest)` explicitly creates a Linux root `fq_codel` using native microsecond target/interval, packet limit, memory-byte limit and ECN choice. Unspecified flow-table/quantum settings retain kernel defaults. `removeFairQueue` requests explicit cleanup.

Like TBF, CREATE|EXCL refuses explicit root replacement, while implicit handle-zero defaults may be replaced. Configuration persists after process exit; callers own interface lifetime, synchronization and cleanup.

Errors can follow a submitted change. Other OSes return `Unsupported`. FQ-CoDel controls flow queueing and delay, not a bandwidth cap; acknowledgement does not prove latency/fairness performance.

## Explicit FIFO queue control

queueControl exposes fifoQueueRequest, fifoQueueKind::{packets,bytes}, createFifoQueue and removeFifoQueue. Linux maps these to pfifo/bfifo root disciplines through rtnetlink; other platforms return Unsupported after input validation. The limit is a native u32 in the chosen unit; zero explicitly requests a zero-length queue.

These are tail-drop backlog queues, without a bandwidth cap or flow fairness. Native byte accounting includes link headers.

Creation uses CREATE|EXCL with an explicit nonzero major handle; it may replace an implicit handle-zero default but refuses an existing explicit root. Removal matches interface index, handle and native FIFO kind. Privileged replacement and index/handle reuse still require caller synchronization.

Configuration persists until removed; no automatic rollback or cleanup is supplied, and a late timeout is not proof of no mutation. Capability discovery adds controlOperation::interfaceFifoQueue; exhaustive matches must be updated.

Native layout and units follow Linux tc_fifo_qopt and the [iproute2 FIFO manual](https://man7.org/linux/man-pages/man8/tc-pfifo.8.html). The isolated queue runner verifies both kinds' create/readback, duplicate refusal, mismatched-kind refusal and cleanup. It does not measure FIFO drops, ordering under contention or a rate limit.

## PRIO, netem, and queue options

`queueControl` exports `priorityQueueRequest`, `createPriorityQueue` and `removePriorityQueue` for Linux root PRIO scheduling. Supply a nonzero major handle, 2..=16 bands and 16 map entries smaller than the band count. Creation is exclusive and persistent; removal names the interface, handle and native kind.

Coordinate writers and interface lifecycle, since handles are reusable. This API supplies band scheduling, not a rate guarantee or child/filter management. Other OSes return Unsupported. Capability: interfacePriorityQueue. Layout: https://github.com/torvalds/linux/blob/master/include/uapi/linux/pkt_sched.h . Native scheduling behavior remains unqualified.

Queue inventory now exposes optional `priorityBands` with validated PRIO band count and priority map. Unknown queue options remain in unmodeledAttributes. This adds a public queueDiscipline field; downstream struct literals require updating. The isolated priority fixture verifies that native readback exactly matches requested bands/map.

With `queueControl`, `createNetemQueue` configures a persistent Linux root netem queue with added delay, optional jitter and random loss, and a packet limit. Creation is exclusive and the kernel assigns the handle.

Use `listQueueDisciplines` with `queueInfo` to discover the handle on the target interface, then pass the exact interface index and handle to `removeNetemQueue`. Coordinate other writers and interface lifetimes because native handles can be reused. Delay and loss are configured emulation parameters; this API supplies no throughput guarantee.

Other platforms report Unsupported, and compiled discovery uses `controlOperation::interfaceNetemQueue`.

## Read FIFO and FQ-CoDel options

Queue inventory exposes optional `fifoCapacity::packets(value)` or `fifoCapacity::bytes(value)` for native pfifo/bfifo options. Zero remains reported zero. Missing options remain None, malformed lengths fail, and decoded options no longer appear as unmodeled. This adds a public queueDiscipline field requiring downstream struct-literal updates.

Queue records expose optional `fairQueue` FQ-CoDel settings for target and interval in microseconds, packet and memory limits, and ECN. Missing fields remain `None`, and unknown option IDs are retained. Duplicate or malformed modeled options return errors. Kernel time conversion can round requested values on readback.
