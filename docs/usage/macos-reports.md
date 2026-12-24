# macOS traffic reports

[Usage index](../usage.md)

## On this page

- [macOS provider close reports](#macos-provider-close-reports)
- [Optional periodic macOS reports](#optional-periodic-macos-reports)
- [Native macOS XPC setup](#native-macos-xpc-setup)
- [Native report interface contract](#native-report-interface-contract)
- [macOS flow process evidence](#macos-flow-process-evidence)

## macOS provider close reports

With macosFilter, the registered macosFilterController exposes openReports(capacity), returning an Arc<observe::reports::macosFilterReports>. Only one live subscription is allowed per provider process.

Keep the handle alive, drain(limit) to remove bounded FIFO pages, and inspect droppedReports(). Capacity is1..16384 records; drain limits must be1..capacity. Full queues drop new reports; local contention/contained decode panics also increment the saturating local loss count. Native report loss and unobserved traffic are unknown, not zero.

The provider sets shouldReport only on verdicts issued while subscribed. This requests flow-close reports; it does not request periodic statistics or capture preexisting flows. A replacement subscription can receive later reports from flows previously opted in; subscription boundaries are not flow/session boundaries.

Provider stop/restart does not synthesize final reports or clear the queue. Dropping the last handle discards queued records and detaches the subscription, without stopping filtering or undoing report flags already delivered to the OS. A callback already holding a handle may finish after the caller drops its handle.

macosFlowReport preserves native event/action/direction/family/type/protocol codes, optional native flow UUID and app identifier, and numeric local/remote endpoints where representable. Endpoint absence may mean unavailable, non-socket, nonnumeric or unsupported scoped evidence; it never triggers DNS.

App identifiers are not verified executable identity or PID evidence. nativeByteCounts contains (inbound,outbound) raw NEFilterReport counts only for event3/4 (closed/statistics), otherwise None. Interval versus cumulative semantics remain unqualified: do not feed these into delta accounting or sum repeated records.

Debug omits sensitive flow/app/address/count metadata. Normal field access still exposes sensitive metadata to the caller; memory is neither encrypted nor zeroized.

This API lives inside the signed provider process. It creates no XPC service, authenticated app export, persistence, background worker, activation, periodic report timer or cross-process delivery. Common trafficSession dispatch requires trafficObserve as described below. It is source-checked, not native macOS enforcement/coverage qualification.

### Shared traffic API inside a macOS provider

Enable both trafficObserve and macosFilter. After registering the current signed filter-provider process, call openObservationStream(observationScope::macosProvider {capacity:512}). The result is a normal trafficSession plus None for the caller-run processor; Apple's existing provider callbacks drive delivery. openScopedObservation accepts the same explicit scope.

Neither call installs, activates or enables a filter, starts a worker, changes policy, or creates an XPC connection. Before registration the macOS scope returns NotConnected; on Linux/Windows it returns Unsupported without opening another source. The system scope stays Unsupported on macOS: provider-local reports are not a promise of whole-system observation. A preexisting live openReports subscription returns AlreadyExists.

readFlowData(sampleIndex,limit) drains flowReadout::macosReports {reports,losses}. sampleIndex is unused. Limits must be1..capacity (at most16384). Native counts retain the raw report semantics above; no fake flowSnapshot, socket cookie, process PID or byte delta is produced. readLosses returns providerLosses::macosFilter with local droppedReports and nativeReportsLost:None.

The page and drop snapshot are non-atomic, and local drops are not complete acquisition-loss evidence.

close/drop releases this subscription without stopping the native filter. closeWithLosses returns Some(local loss snapshot), not final delivery or native quiescence proof. stopProcessing, readCounters, readFlows and readRequestedPeers remain Unsupported for this source. Call the native filter lifecycle APIs explicitly when the host intends to change filtering.

Compile-capability discovery now recognizes this scoped macOS adapter only when both features are enabled; compiled availability is not runtime authorization, installation or readiness.

### Optional periodic macOS reports

Close-only openReports(capacity) and observationScope::macosProvider remain unchanged. Opt in using controller.openPeriodicReports(capacity,macosReportFrequency::medium), or openObservationStream(observationScope::macosPeriodicReports {capacity:512,frequency:macosReportFrequency::medium}) with trafficObserve+macosFilter. low/medium/high map to native frequencies1/2/3.

Apple's documented cadence is approximately5s/1s/0.5s, not a timer guarantee; larger report volume increases queue pressure and processing cost. No periodic mode is selected automatically. The requested selection is visible through macosFilterReports::frequency(); None means close-only requests.

The controller checks whether a native verdict supports setStatisticsReportFrequency: before attaching a periodic subscription and returns Unsupported if absent. Apple documents this property as macOS10.15.4+. Wrong-OS periodic scopes return Unsupported; the current process must still register its filter provider before a native subscription can open.

Single-subscription, bounded queue, loss and privacy behavior are shared with close reports. Source support does not prove native cadence or delivery.

Cadence applies only to verdicts issued after subscription. It does not retrofit existing flows or re-evaluate policy. Dropping a subscription cannot clear report flags on existing flows: they may continue generating native reports until they close, even when the library discards callbacks.

Reopening with another cadence or close-only mode may receive statistics from previously opted-in flows. Treat frequency() as requested configuration, not a promise about every incoming record. Do not aggregate periodic nativeByteCounts into usage/bandwidth: interval versus cumulative semantics remain unqualified, and flow-close reports can overlap prior statistics.

Primary contracts: [Apple report frequency](https://developer.apple.com/documentation/networkextension/nefilterreport/frequency?language=objc) and [statisticsReportFrequency](https://developer.apple.com/documentation/networkextension/nefilternewflowverdict/statisticsreportfrequency?language=objc).

Native callback delivery, timing, count semantics and unsubscribe/reopen behavior still require the signed macOS qualification below.

### Native macOS XPC setup

Optional macosXpc uses the already-pinned objc2/Foundation bindings; it does not enable NetworkExtension, Tokio, a listener or automatic runtime. protocols::xpc::newMacosXpcIdentity(teamId,signingId) builds a bounded canonical requirement: Apple generic anchor, exact code-signing identifier, exact leaf certificate Team ID.

The signing identifier normally equals the bundle ID but is not a verified CFBundleIdentifier or filesystem path. Team IDs must be exactly10 uppercase-alphanumeric characters; signing/service names are1..255 ASCII letters/digits/dots/hyphens without empty dot components. There is no arbitrary requirement text, wildcard or ad-hoc signature option.

Supply policy from trusted host configuration. requirement() exposes canonical policy explicitly; Debug omits it.

On macOS, newMacosXpcConnection(service,macosXpcScope::user|system,&peerIdentity) returns an owned unactivated NSXPCConnection. Native signing enforcement is installed exactly once before returning. user selects the ordinary launchd lookup namespace; system requests the privileged namespace without granting administrator authority. newMacosXpcListener(service,&peerIdentity) similarly returns an unactivated Mach-service NSXPCListener with incoming signing checks.

Runtime selectors are checked first and absence returns Unsupported; no UID/PID/path fallback or automatic elevation is used. Apple documents these signing methods as macOS13+. Setup success means configured enforcement, not a completed handshake or verified peer.

The host must provide the actual launchd/system-extension Mach-service registration and entitlements, interfaces and retained delegate, error/invalidation supervision, user/action admission, bounded serialization and explicit activation/invalidation. Configure each side to expect the other side's signing identity; the service name is not identity.

Never call setCodeSigningRequirement again on a returned connection: Apple treats repeated calls as an XPC error. Returned native objects expose native methods; the host is responsible for preserving these invariants. Dropping a reference is not a documented quiescence/cleanup guarantee for an activated connection; invalidate explicitly.

Native signing enforcement is not user authorization, permission to change network rules, proof of a hardened process, or protection against an already compromised peer. Do not export report/history methods merely because setup succeeded. No provider-to-host report service, UI integration or packet/history persistence is added by these constructors.

Compiled discovery reports only protocolOperation::macosXpcSetup, and native execution remains pending.

Primary contracts: [Apple connection requirements](https://developer.apple.com/documentation/foundation/nsxpcconnection/setcodesigningrequirement(_:)), [listener requirements](https://developer.apple.com/documentation/foundation/nsxpclistener/setconnectioncodesigningrequirement(_:)), and [requirement language](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/RequirementLang/RequirementLang.html).

### macOS report reader grants

With macosXpc+macosFilter on macOS, observe::access::newMacosReportAccess(reports) wraps an existing Arc<macosFilterReports>. It starts with no readers, including root. A trusted host controller calls replaceReaders(revision,&[nativeUid]) after separately authorizing the change. Revisions must be nonzero and strictly increasing; at most64 distinct UIDs are allowed, with u32::MAX rejected.

An empty list revokes all readers. Revisions are in-memory only; restarting starts denied again. At revision exhaustion close remains available independently of the revision counter.

An exported native method calls access.getPage(limit) synchronously on its XPC callback thread. The native adapter gets NSXPCConnection.currentConnection and effectiveUserIdentifier; no caller UID is accepted as a request parameter. Missing native context is denied, including after moving work to a different task/queue.

The gate checks the current reader list on every call, then drains1..256 records (also no more than source capacity). Denied/invalid/closed/poisoned reads do not consume records. The returned macosReportPage includes the admitting grantRevision, raw reports, local droppedReports and nativeReportsLost:None. It is a record-count bound, not an encoded-message byte bound.

Grant replacement is serialized with page admission/drain. Already returned pages cannot be recalled by revocation; this is not a guarantee about when a queued native reply reaches a client. All granted users can drain the whole source, not just their own flows; pages are destructive shared reads, not a broadcast.

Choose reader grants accordingly. Page Debug uses the reports' redacted Debug. Explicit field access still exposes sensitive data.

close() permanently rejects later reads/grant updates and is idempotent. It does not disable the filter or discard other owners' handles; the source may continue collecting until all subscription handles are dropped. Poisoned grant state fails closed. The host must bind this gate to its signing-checked listener and the intended connection before exporting a method.

The gate does not independently verify that binding, provision a listener, serialize data, enforce per-action admin approval or supervise connections. Do not expose replaceReaders as an unauthenticated RPC. A complete provider-to-host export service remains pending.

Native context contracts: [current connection](https://developer.apple.com/documentation/foundation/nsxpcconnection/current()) and [effective user identifier](https://developer.apple.com/documentation/foundation/nsxpcconnection/effectiveuseridentifier).

### Bounded report wire pages

With macosFilter, observe::reports::macosReportPage is available for encoding/decoding on any compiled target. The earlier observe::access::macosReportPage path remains a re-export where access is available. page.encode() borrows the owned page and returns bounded binary bytes; macosReportPage::decode(bytes) strictly parses the entire reply.

Encoding invalid public fields returns InvalidInput; malformed wire input returns InvalidData. maxMacosReportRecords is256; maxMacosReportBytes is828448. No packages, compression, persistence, signing or encryption are added.

Version1 retains raw native event/action/direction/family/type/protocol codes, full-width unsigned counts, UUID/app metadata and numeric endpoints including IPv6 scope/flow fields. Unknown optional values remain distinct from present zero. Counts are accepted only on closed/statistics events; they remain unqualified raw counts, never normalized totals or deltas.

UTF-8 app identifiers are capped at3072 bytes, matching the native1024-UTF16-unit upper bound; a present flow ID must be a36-byte UUID. Unknown versions/tags, nonzero absent-field padding, inconsistent counts, invalid UTF-8, truncation, trailing bytes and oversized pages are rejected without partial-page results. Empty pages are valid after a nonzero grant revision.

On macOS, page.toNativeData() creates an owned immutable NSData reply object without sending it. Encoding failure leaves the owned page available to its caller. macosReportPage::fromNativeData(data) checks native length before copying, then runs the strict parser. Supply an immutable reply with no concurrent mutation.

This bounds the extra Rust copy and parse; it cannot bound memory Foundation allocated before delivery. The host must still configure allowed native classes/interfaces, signing/user admission, reply deadlines, concurrency and connection cleanup. A valid grantRevision in decoded bytes is metadata, not proof of authorization.

Encoded pages contain private endpoints and app metadata: do not log wire bytes or NSData Debug output. Returned pages are destructive source reads and cannot be recalled; neither the codec nor NSData conversion guarantees receipt, acknowledgement, retransmission or exactly-once delivery. Do not discard an owned page on an encoding error by treating serialization as a completed native reply. The complete signed provider report service remains pending.

### Native report interface contract

macosXpc on macOS exports newMacosReportInterfaces(), returning owned requests/responses NSXPCInterface objects. The factory registers immutable process-lifetime protocol metadata, configures NSData as the class set for response argument2, and verifies typed protocol lookup matches that metadata.

It does not attach an exported object, authenticate a caller, activate a connection/listener or create a worker.

Both methods return void: requestReports(requestId:u64,limit:u32) and deliverReports(requestId:u64,status:u32,data:NSData?). They use the bidirectional connection interfaces rather than a reply block, so response data is configured with ofReply:false. The provider exports requests and sets responses as its remoteObjectInterface; the client exports responses and sets requests as its remoteObjectInterface.

Configure the corresponding exported objects before activation, and retain/supervise them and their native connection.

Typed macosReportRequests/macosReportResponses protocols let Rust exported objects implement these selectors. Call newMacosReportInterfaces before registering/touching a class that adopts them. Runtime names unifinetReportRequests1/unifinetReportResponses1 are reserved to this crate; do not predeclare them in the same process.

Foreign name ownership or failed/mismatched registration returns an error instead of reusing unverified metadata. Repeated successful factory calls reuse the owned protocol definitions. Returned native interface objects remain host-owned; do not broaden class sets or swap roles after binding.

The version1 contract requires a nonzero requestId, limit of 1 to 256 (also within source capacity), and request-correlated responses. macosReportStatus codes are success0, denied1, invalidRequest2, unavailable3 and internalError4; TryFrom<u32> rejects unknown status. Success requires one bounded UNFR page in NSData; errors require nil data and no private error strings.

These are protocol requirements for the exported objects/client receiver, not validations performed by the metadata factory. The receiver must check actual data/status/ID consistency and native size before decoding. A class whitelist alone does not establish caller authorization or a receive-memory bound.

Owned client/server entry points are described below. Live signing, method/class rejection and native lifecycle qualification remain pending. This contract is source-checked; run the SDK/native gate before using it. [Apple's XPC service guide](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingXPCServices.html) documents void/arithmetic/secure-coding methods and responses through a bidirectional exported interface.

With macosXpc+macosFilter, decodeMacosReportResponse validates a response against the host-owned pending nonzero request ID and page limit. It rejects mismatched IDs, unknown statuses, success without data, errors with data, malformed pages, and excess records. Valid replies produce macosReportResponse::page or rejected(status).

Pass only bytes from the intended authenticated connection; validate native NSData size before copying. This helper does not track pending requests, enforce deadlines, prevent replay, or authenticate peers. The owning receiver must consume a request once and reject late or duplicate callbacks.

macosXpc+macosFilter also exports newMacosReportExchange: one pending request per authenticated native connection. Reserve with begin(limit, positiveTimeout) before sending, then complete(requestId,status,bytes) on that connection's response callback. Complete consumes a matching request even for malformed/error replies; unknown or duplicate IDs cannot consume a different pending request.

It checks the monotonic deadline before and after decoding. IDs are nonzero, strictly increasing, and never wrap; exhaustion requires disposing the connection, not resetting its exchange.

Use pendingDeadline to schedule a host timer and expire to resolve a timeout once. A pending request stays busy until completion, explicit expiry or cancel(requestId); begin never silently evicts it. Cancel on send failure or local abandonment. Cancellation/expiry does not undo a server-side queue drain or stop already-sent native work, so data can be lost and must not be retried as if delivery were guaranteed.

Close permanently on native interruption/invalidation/disposal, resolve any host waiter, and separately invalidate/release native objects. A fresh connection gets a fresh exchange; exclude old callbacks before attaching it. There is no timer thread, automatic reconnect, waiter storage or native activation in this state machine. Mutable access must be serialized by the host.

On macOS, macosXpc+macosFilter exports newMacosReportClient(service, scope, expectedPeer). It owns the native connection, configures both protocol roles and a private response object, installs native signing checks/failure handlers, then activates. Constructor success is local setup, not a completed handshake or server read authorization.

No launchd registration, entitlement, reader grant, admin prompt or provider request handler is created. The macOS13 signing-enforcement runtime guard still applies.

Call request(limit, positiveTimeout), then poll takeResponse from a bounded host event/timer loop. Request returns a local correlation ID; takeResponse returns None while waiting, one page/rejection on success, or one I/O error. There is one pending request and one unread result; unread results cause WouldBlock.

Native callback identity must equal the privately owned connection; missing/foreign context permanently fails the local exchange. Unknown/obsolete IDs are discarded before copying. Replies are size-checked before an at-most828448-byte Rust copy, then decoded using the common response validation.

Foundation has already received/decoded native objects, so this is not a bound on pre-callback OS memory or malicious-peer message flooding.

No native object is transferred into the shared Rust state. The handle pins its connection and private exported receiver. The receiver and native handlers hold only weak Rust state references. Client ownership can transfer under Apple's documented NSXPCConnection Sendable contract; mutable operations stay serialized and no blanket Sync implementation is provided.

Rust panics are contained at callback boundaries and poisoned state rejects reads/requests. Native proxy failures return an io::Error with a macosXpcError inner value: inspect its numeric code and optional256-byte domain explicitly via get_ref/downcast_ref. Debug/Display omit the domain; NSError userInfo/localized messages are not copied or logged.

Interruption/invalidation permanently fails the exchange; this client never attempts implicit reconnection. Close or drop invalidates the native connection and discards unread data. Callback disposal is checked under the inbox lock, so queued callbacks cannot repopulate it after close.

Timeouts are cooperative: response/error callbacks or takeResponse observe expiry, not a background timer. Close/drop is local invalidation, not remote filter shutdown or proof of native queue quiescence. Source reports may already have been drained when a response times out or the connection is lost; surface that unsuccessful read and its possible gap.

The server/exported request object is described below; signed interprocess transfer/cleanup require the native qualification guide.

Compiled discovery exposes protocolOperation::macosReportClient separately from macosXpcSetup. The client requires both macosXpc and macosFilter on macOS; compiled does not establish OS version, correct signatures, launchd availability, server grants or native qualification.

On macOS with macosXpc+macosFilter, newMacosReportServer(service, expectedClientIdentity, Arc<macosReportAccess>) owns and activates a private Mach-service listener. Its native incoming signing requirement is set before activation, and it retains its weak-property listener delegate. The host must provision the service's launchd registration/entitlements and native event loop.

Returning is local setup, not proof that registration, readiness or a client handshake succeeded. The constructor grants nobody access, including root, and exposes only the report request method. Reader-grant updates remain trusted host operations, never remote methods.

Admission checks the actual listener identity and native connection EUID against current grants without draining records. Before resume, each admitted connection receives fixed request/response interfaces, a private retained request object, and weak interruption/invalidation handlers. maxMacosReportConnections is8, counting configuring reservations.

Connection IDs never wrap/reuse within the server. Each exported request checks the native current connection, concrete receiver, admitted native EUID, nonzero increasing request ID, page limit of 1 to 256 and macosReportMinInterval (250 ms since the previous request). Wrong context, duplicate/stale IDs, invalid limits or faster requests disconnect before source access.

Space client requests at least 250 ms apart. A one-second host poll is a reasonable starting point. This is per-connection rate control, not a global/per-user or connection-churn denial-of-service guarantee. Native Foundation allocation/message queues precede these Rust checks.

Each accepted request then performs a fresh grant-checked page read in the original native callback context. Revocation denies subsequent reads even on an existing signed connection. All allowed users drain the same source; this is not per-user filtering or broadcast. The host and client must agree on a page limit within source queue capacity.

Responses carry bounded NSData on success and no data/private error messages on denied, invalidRequest, unavailable or internalError. Already admitted pages/queued replies cannot be recalled after revocation or shutdown, and a failed send may follow a completed source drain. Surface failed reads as possible delivery gaps.

Close/drop stops admission, removes all reservations/connections, invalidates peers outside the pool lock, detaches/invalidates the listener and releases its delegate. It does not disable filtering, revoke the shared access controller or guarantee native queue quiescence. Both exported request objects and native handlers use weak server state, avoiding a connection/server retain cycle.

A private retained-connection wrapper implements only Send based on Apple's NSXPCConnection Sendable contract; listener/interfaces are not wrapped, and public server handles preserve native thread restrictions. No native object is sent while a Rust pool lock is held. [Apple's listener contract](https://developer.apple.com/documentation/foundation/nsxpclistenerdelegate/listener(_:shouldacceptnewconnection:)) requires configuration and resume before acceptance; the [connection contract](https://developer.apple.com/documentation/foundation/nsxpcconnection) lists Sendable.

This is source-checked implementation, not verified signed interprocess service behavior. Compiled discovery exposes protocolOperation::macosReportServer; it requires both features and macOS.

With trafficObserve+macosFilter+macosXpc, observationScope::macosService { service, namespace, peer, timeout } opens the exact signed service through openObservationStream. service is the registered Mach name, namespace is explicit user/system, peer is a trusted macosXpcIdentity, and timeout must be positive/representable.

The scope returns the common trafficSession and no processor; it neither installs/enables a filter nor grants read access. Native launchd policy may start an already registered peer on connection. Unsupported platforms return Unsupported without substituting a local/system source. Compiled discovery uses inspectionOperation::remoteTrafficObservation; compiled does not prove signatures, registration, grants or readiness.

Remote readFlowData is nonblocking. Its first call submits a bounded request and returns WouldBlock; poll with the same limit of 1 to 256 until a page/error arrives. WouldBlock also covers the safe request interval and never means a successful empty page. A genuine empty page is returned as flowReadout::macosRemoteReports { page }. sampleIndex is unused.

The page preserves its grant revision, raw reports/count basis and provider-loss header. Page limits must fit the server's source capacity. After a successful read, the adapter waits at least250ms from local completion before sending the next request, so delayed delivery cannot compress the server-side interval.

No polling thread, task, sleep or automatic reconnect is created. Drive polling from the host's bounded event/timer loop.

Remote readLosses returns macosRemoteFilter: droppedReports and grantRevision are None until a page arrives, then retain the last received values; nativeReportsLost remains whatever the page reported, including unknown. These are last-observed source metadata, not current authorization or a live/final source snapshot. failedRequests separately counts submitted reads that end unsuccessfully or are abandoned by closeWithLosses; it is not a lost-report/byte count.

Local invalid limits, pending/cooldown polling and failures before submission do not increment it. readLosses does not receive/expire a pending read. closeWithLosses observes abandonment and returns the available metadata; it cannot obtain final provider counters or prove native delivery/quiescence.

Plain close/drop also invalidates the client, without reporting a final snapshot.

A remote request rejection, malformed reply, native error or timeout closes this common session; failed/abandoned reads count once, last successful source counters remain available, and future reads return NotConnected. Reopen explicitly after resolving authorization/service failure; the adapter never joins a replacement service silently.

A read admitted/drained at the server may be lost on timeout/close. Local page-limit mistakes preserve an outstanding request; complete it with its original limit or close. Shared remote queries serialize the native client in a mutex. Common trafficSession remains Send+Sync; only native connection ownership uses the already documented narrow Send wrapper, not listeners/interfaces or a blanket external trait override.

In-provider scopes and their original readout/loss variants keep their behavior.

## macOS flow process evidence

With macosFilter on macOS, call `observe::reports::getMacosFlowProcesses(&flow)` during your native NEFilterDataProvider callback. It returns separate optional sourceApp and sourceProcess records containing processId and raw signed processVersion. Apple distinguishes the responsible app from the process that opened a brokered connection; neither role is silently substituted for the other.

Unsupported runtime selectors or absent tokens remain None; wrong-size tokens or nonpositive native PIDs fail the call. Native libbsm accessors interpret the token; raw tokens and flow objects are not retained. Debug hides PID/version values.

This is native evidence at the flow callback, not a retained process handle, live lookup, executable signature/identity or authorization decision. PID version is not process start time and can change across exec; do not insert it into Linux start-time fields. Consumer-supplied records are not authenticated evidence.

Keep flow IDs/roles and your observation session when associating it with later reports, and use separate native executable validation for authorization. This operation does not automatically alter the version1 report wire, account bytes or establish exclusive socket ownership. Missing evidence stays unknown.

Native signed callback, brokered-app/process distinctions, lifetime behavior and runtime linkage still need Mac qualification.

Sources: [Apple source app audit token](https://developer.apple.com/documentation/networkextension/nefilterflow/sourceappaudittoken), [creating-process token](https://developer.apple.com/documentation/networkextension/nefilterflow/sourceprocessaudittoken), [Apple audit-token accessor guidance](https://developer.apple.com/documentation/endpointsecurity/es_process_t/audit_token), and [XNU process/version validation](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c).

### Opt-in process evidence in macOS report pages

Call `reports.enableProcessEvidence()` on the Arc returned by the provider controller's openReports/openPeriodicReports before receiving the flows you want to inspect. This one-way opt-in affects future callback reads only; previously queued or already in-flight reports can lack evidence. Each report now has optional processes with separate sourceApp/sourceProcess PID/version evidence.

Missing native flow/tokens/selectors remain unknown roles; malformed audit data drops the whole report and increments droppedReports. The existing common macosReports readout and signed report-page transport retain these fields without a long-lived flow-ID cache or normalization into Linux start-time identities.

Pages containing a processes value automatically encode UNFR version2, adding17 bytes per record with explicit optional-role tags and signed raw PID versions. New decoders accept version1 and version2. Reports with processes:None still encode byte-compatible version1. Old clients reject version2, so update every report consumer before enabling capture; there is no negotiation or silent evidence stripping.

Mixed legacy/attributed records are supported. Maximum full page size grows from824096 to828448 bytes; unknown versions, zero/out-of-range present PIDs and nonzero absent-role padding fail parsing. Raw token bytes never enter the queue or wire. Native count/loss uncertainty, grant checks and endpoint/signature requirements remain unchanged.

## macOS app identifier availability

Native macOS filter reports leave `appIdentifier` unknown because `NEFilterFlow.sourceAppIdentifier` is unavailable on macOS. Explicit process capture uses the separately represented source-app/source-process audit-token evidence; it does not invent a bundle identifier from a PID.
