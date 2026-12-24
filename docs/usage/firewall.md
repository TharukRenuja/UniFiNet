# Firewall and flow filtering

[Usage index](../usage.md)

## On this page

- [Temporary endpoint blocking](#temporary-endpoint-blocking)
- [Windows temporary endpoint firewall](#windows-temporary-endpoint-firewall)
- [Shared outbound flow decisions](#shared-outbound-flow-decisions)
- [Native transient inbound blocks](#native-transient-inbound-blocks)

## Temporary endpoint blocking

Enable `firewall` and use `control::firewall::{createTransientBlocker, endpointBlock}`. Create a controller, then call `replace(&rules)` with literal IP addresses, nonzero destination ports and `system::socketProtocol::tcp` or `udp`. An empty replacement removes its drops. At most 256 rules are accepted; validation happens before native changes.

Linux requires libnftables.so.1, CAP_NET_ADMIN in the calling network namespace, and native owner-table support. Creation exclusively creates a random owned table; it never adopts an existing table or installs a service. Rules affect locally generated outbound traffic from all processes in that namespace.

These are drops only: removing one does not override another firewall's denial. Windows uses the native adapter described below; macOS and other operating systems currently return Unsupported.

Keep the controller alive on its creating thread. On Linux, dropping it, process exit, or a native batch error closes its owner socket and releases its rules.

On Windows, closure requests dynamic-session cleanup; BFE/RPC rundown controls cleanup timing. After a native error the controller is unusable; create a new one. Validation and namespace-mismatch failures retain existing rules. This is transient availability behavior, not persistent or fail-closed protection.

A broker must authenticate and authorize callers before invoking this API; the library does not elevate or display approval dialogs.

Native libnftables calls are synchronous without a hard deadline. Requests and copied diagnostics are bounded, but native internal allocation occurs before library bounds.

Use a worker thread. No app identity, inbound policy, CIDR rules, allow overrides, persistence, capture or service integration is supplied. Fragmentation, offload, NAT, and coexistence with a real host firewall manager are unverified.

## Windows temporary endpoint firewall

The same `firewall` API now uses a local WFP dynamic session on Windows. It needs native BFE access and filter-add permissions, normally an administrator, and rejects thread impersonation. It does not elevate or show a UAC dialog. Privileged Windows runtime validation remains pending.

Each rule selects exact remote IP, remote port and TCP/UDP protocol at ALE_AUTH_CONNECT_V4/V6, with block action, no persistent/boot flags and fresh BFE-generated filter keys. It uses the built-in universal sublayer and modifies only filter IDs created by its own session. Replacement deletes its previous IDs and adds new filters in one native transaction.

A native error aborts the transaction and closes the controller. Validation or impersonation errors leave the existing policy intact. The native return code is retained. Transaction-start waiting is set to one second; native RPC operations have no hard overall deadline.

This is outbound connection authorization and native reauthorization, distinct from Linux output packet drops. It does not promise to cut every already-established flow immediately or cover all compartments, forwarding, containers, IPsec/callouts or arbitration with other products. No allow rules or global flush are installed.

Dynamic-session teardown/rundown is intended to remove these temporary objects, including process exit; immediate removal after RPC failure/crash is a native proof gate. Persistent/fail-closed protection and app identity remain separate work.

## Destination subnet blocks

The optional firewall controller also accepts `subnetBlock { network, prefixLength, port, protocol }` through `endpointBlocker.replaceSubnets(&rules)`. This replaces that controller's entire block set, including earlier endpoint rules. Supply a canonical network base: `192.0.2.0/24` is valid, while `192.0.2.1/24` is rejected rather than silently widened.

IPv4/IPv6 prefix lengths are checked, ports remain 1..=65535 and the batch limit remains 256. `/0` explicitly selects every address in its family; `/32` and `/128` select single hosts. No interface/zone or application identity selector is implied.

Existing `replace(&[endpointBlock])` callers remain compatible and are converted to exact host prefixes; `subnetBlock::from(&endpointRule)` permits mixing explicit host rules into a subnet replacement. All validation precedes native mutation, preserving existing policy on invalid input. The same owned transient cleanup, namespace/session scope and native-failure behavior apply.

Linux uses nftables prefixes; Windows uses native WFP host-order IPv4 masks or IPv6 prefix conditions. A native batch failure still releases this controller's blocks; this is not persistent or fail-closed policy.

## Windows application-scoped endpoint rules

With `firewall`, `resolveWindowsApplication(absolutePath)` returns an owned opaque native WFP application ID. `endpointBlocker::replaceForWindowsApplication(&identity, &subnetRules)` adds an ALE_APP_ID condition alongside the existing address/port/protocol conditions and replaces only this controller's filters transactionally.

It does not block every destination for an application. Identity is native path-derived metadata,not executable contents/signature/PID lifetime; updates,reparse paths,shared hosting,packaged apps and privileged changes need separate qualification. Debug excludes path bytes. Path and returned native data are bounded; native memory is freed with FwpmFreeMemory0. No automatic file hashing/canonicalization or approval.

Existing native privilege/non-impersonation/ALE/reauthorization/dynamic-session failure and cleanup limits apply. New filters are not persistent,global allow rules or guaranteed existing-connection termination. Native Windows tests compile here; they have not run. `tests/native/application.ps1 -AllowLocalFilter` checks current-executable identity,one ephemeral loopback TCP endpoint blocked and restored after clear.

This is a privileged test. Different-executable isolation,IPv6,native failures,existing flows and file replacement remain pending.

Linux `endpointBlocker::replaceForLinuxSocketUid(nativeUid, &subnetRules)` narrows all replacement rules with nftables originating-socket UID metadata. It is not a PID/executable/signature identity or necessarily the sender task's current UID. Inherited/passed sockets may retain another owner.

UID meaning follows native user/network-namespace mapping; u32::MAX is rejected. Rule validation precedes native changes; owned-table replacement,fail-open cleanup and no-global-allow semantics remain unchanged. It replaces the entire controller policy; it does not combine with previous quota/application scopes.

## Linux socket-cgroup endpoint rules

With `firewall`, `endpointBlocker::replaceForLinuxSocketCgroup(relativePath, &subnetRules)` replaces this controller's entire policy with outbound endpoint/subnet drops scoped to a native socket cgroupv2 ancestor. Supply a path relative to `/sys/fs/cgroup`, without a leading slash. Descendant socket cgroups match too.

Paths allow simple ASCII components only, at most 255 levels and 2048 bytes; root scope, traversal and command syntax are rejected. The resulting native batch is limited to 256 KiB.

The host must keep its cgroup namespace aligned with the mounted cgroup tree and manage that tree's lifecycle. First use retains the namespace descriptor; later namespace changes are denied while preserving the prior policy. Native submission resolves the cgroup identity at that time: this is not a durable path binding, executable identity or managed application policy.

Moving a task does not reassign existing sockets; inherited or transferred sockets retain native membership. The library does not create cgroups or move processes.

Validation failures preserve policy. Native submission failure closes the transient controller and releases its drops, as with other replacements. An empty rule list clears policy without resolving the path. There is no fail-closed, persistence or existing-connection termination guarantee. The isolated Linux proof covers TCP/UDP over IPv4/IPv6, unrelated-cgroup allowance, invalid-input preservation, namespace-change denial and normal cleanup; descendant membership, migration, path recreation and crash behavior for this selector remain unqualified. See [native verification](../check.md).

## Discovering compiled control support

`capabilities::getCompiledCapability(controlOperation)` is dependency-free build metadata for endpoint blocks/quotas,socket-UID/socket-cgroup/application-path blocks,interface token buckets,socket-flow shaping and packet devices. Status distinguishes featureDisabled,notImplemented and compiled; nativeScope distinguishes each provider's actual selector/coverage model.

Scope describes the target's implementation even when its feature is disabled; unimplemented target scopes are unavailable.

This does not open devices,load DLLs,start services,request approval or prove runtime readiness. `compiled` still requires native privileges/services/drivers/ABI and real operation error handling.

Windows packet-device support needs the explicit trusted-Wintun entry point; it does not imply createPacketDevice exclusive-name support. This control query covers the listed controls; see [inspection and protocol discovery](diagnostics.md#discovering-inspection-and-protocol-entry-points) for the other categories.

Hosts must not treat this metadata as permission,security policy or a runtime probe.

## Shared outbound flow decisions

With `firewall`, `control::flows::flowPolicy::new(revision, rules)` builds an immutable snapshot from at most256 existing canonical `subnetBlock` rules. Revision zero is rejected; host-bit, prefix and port validation reuses the native controller's validator. `evaluate(direction, destination, protocol)` returns `flowPolicyResult { revision, decision }`.

Direction, destination and protocol are optional native evidence. Known outbound endpoints match destination subnet/port/protocol; the first matching block returns its rule index, otherwise allow. Inbound is outOfScope. Missing evidence, unspecified destination or port zero returns insufficientEvidence, including for an empty policy.

This helper installs nothing, performs no I/O, allocates nothing during evaluation and does not authenticate policy writers or convert decisions into native verdicts. The host must publish/revoke authenticated snapshots, enforce revision ordering, and decide how to handle insufficient evidence or unavailable policy.

Keeping an old snapshot does not make it current. IPv4/IPv6 are exact families, mapped IPv6 is not normalized, and these rules have no interface scope. Native per-flow admission does not imply re-evaluation of established flows or equality with Linux packet filtering. macOS endpointBlocker remains Unsupported until its provider/control integration exists.

Run `cargo run --locked --features firewall --example flows` for a self-checking, data-only example of blocked, allowed and missing-evidence decisions. It opens no sockets and installs no rules.

### macOS native flow bridge

Optional `macosFilter` supplies `control::flows::evaluateMacosFlow(policy, flow)` and `macosFlowVerdict(result)` on macOS10.15+ for an existing signed NetworkExtension host. Native NEFilterFlow/NEFilterNewFlowVerdict types are re-exported. The bridge reads direction, socket type/protocol and a bounded numeric legacy NWHostEndpoint; it makes no DNS calls, exports no app token/content and registers/activates no provider.

Only TCP stream/UDP datagram combinations and matching native IPv4/IPv6 endpoint families are classified. Named/scoped-text ports/hosts, nil endpoints, unsupported types, unknown direction and oversized metadata stay insufficient evidence.

`macosFlowVerdict` returns a native allow/drop verdict only for definite shared-policy decisions. None requires an explicit host choice (such as appropriate native deferral); never convert it to allow automatically. The host must supply native flow objects, current authenticated policy snapshots, lifecycle/settings/approval and callback verdict delivery.

Legacy endpoint availability and thread/callback lifetime still need real SDK/runtime qualification. This is an adapter for a host provider, not installed enforcement; macOS endpointBlocker remains Unsupported. Run `sh tests/native/filter.sh` for Swift/API and Objective-C constant preflight on a real Mac, then qualify actual callbacks separately.

## macOS socket-filter provider lifecycle

`macosFilter` now supplies the native `unifinetSocketFilterProvider` subclass of `NEFilterDataProvider`. A signed macOS 10.15+ system-extension executable must register it on the main thread with `registerMacosFilterProvider(validatedPolicy, fallback)` before calling `startMacosFilterExtension()` once and maintaining its native main run loop.

Set `NetworkExtension` → `NEProviderClasses` → `com.apple.networkextension.filter-data` to `unifinetSocketFilterProvider` in the extension Info.plist. These functions do not activate a bundle, save preferences, show approval or install enforcement.

Registration returns a process-local controller for authenticated host code to publish strictly newer policies or revoke a current/newer revision. The caller must explicitly choose allow/drop fallback for insufficient metadata and out-of-scope flows. Missing/revoked policy, inactive/foreign instance, contention or poisoned state drops new flows regardless of those fallbacks.

New-flow evaluation takes no blocking IPC, DNS or filesystem action. Control updates and native stop serialize through a short mutex; temporary query contention may drop an otherwise allowed new flow.

Start completion succeeds only with available policy and no active instance. Stop or instance disposal revokes that instance's policy and preserves its revision watermark; a subsequent start requires a newer publication. Retained per-instance allocation identity prevents a stale instance's callbacks from acting for a new one.

Already allowed native flows are not retroactively revoked. A process restart resets the watermark: the host must restore trusted policy/authority and prevent replay. The controller is not an IPC authentication scheme.

Rust evaluation panics are contained before returning to native code; they produce drop/start-failure behavior. A host panic hook can still log panic details; no content buffers or app audit tokens are exported by this provider. This is a flow-decision provider, not a traffic-byte collector. No platform capability/parity claim follows from registration alone.

### macOS filter preference changes

`control::filter::requestMacosFilterChange` accepts an explicit `macosFilterChange::configure`, `setEnabled` or `remove` request and a `Send + 'static` completion callback. Call it on the authorized host app's main thread, with its native run loop running. Inputs use a nonempty ASCII bundle ID bounded to 255 bytes and, for configure, a nonempty label bounded to 512 UTF-8 bytes without control characters.

Invalid input and concurrent wrapper requests fail before native submission; an early `Err` does not invoke completion.

Every accepted request loads the calling app's `NEFilterManager` preferences first. Configure can create an absent configuration; all existing configurations require the exact explicit data-provider bundle ID. Enable/disable/remove reject absence, ambiguous/foreign IDs and packet-filter scope.

Existing vendor/security/grade settings are preserved; configure changes only the data-provider ID, socket/packet flags, display label and enabled flag. The host must understand effects of the settings it preserves when enabling its configuration. Direct singleton use must be serialized with this wrapper, and external/system changes can still race native persistence.

Completion returns save/remove acknowledgement or a stage-tagged error. Native `NSError` objects are retained unchanged for explicit inspection; Debug omits their potentially sensitive userInfo. `callbackFailure` is an unknown-outcome diagnostic, not rollback evidence. Native/user approval failures are not converted into success.

Acknowledgement does not establish extension activation, provider readiness, actual traffic blocking or removal of every existing flow.

This is callback-driven native work with no hidden worker, hard deadline, cancellation or automatic retry. Keep the main run loop alive. If native completion never arrives, this wrapper remains busy even if callback storage is released; the host must reconcile/supervise rather than overlap or blindly retry.

Callback storage is thread-safe and does not capture a native manager object; Apple's documented completion path is the main thread. Rust callback panics are contained, but host panic hooks may log details. This helper does not sign/install/activate an extension or provide an authenticated approval channel.

### macOS system-extension activation

`control::filter::requestMacosExtension(identifier, operation, replacement)` submits an explicit `activate` or `deactivate` request on the containing app's main thread and returns an owned `macosExtensionRequest`. This is a macOS10.15+ SystemExtensions operation, separate from enabling filter preferences.

It requires an appropriately installed, signed and entitled app with its real extension under `Contents/Library/SystemExtensions`. Native signing, identity, location and approval checks remain Apple's authority; this API bypasses none of them.

Retain the request and keep the main run loop alive. `status()` returns the latest pending approval/replacement flags, completion, reboot-required outcome, retained native NSError failure or an unknown raw result. It is a latest-state view, not a complete event history. Debug does not expand native error details.

Callbacks are bound to the exact retained native request; unexpected/reentrant callback evidence loss is an error. First terminal outcome wins within this handle.

Replacement requires the host's explicit `deny` or `allow` decision. Allow accepts any version conflict Apple offers, including a downgrade; use deny unless the host's trusted upgrade policy authorizes that scope. Deactivation requires deny. Reboot-required deactivation can leave the extension operational until restart; reboot-required activation is not active yet.

Neither completed activation nor preference acknowledgement proves the content-filter provider has started or blocked a controlled flow.

The main-thread-owned handle keeps the delegate alive. Dropping it detaches observation, not native cancellation, rollback or deactivation. No worker, polling loop, timer, hard deadline or automatic retry is created. Multiple explicit requests may supersede each other; the host owns ordering, reconciliation and restart behavior.

App activation, preference enablement, provider readiness and authenticated policy publication must remain separate stages.

### Policy delivery through managed macOS preferences

The containing app can send `macosFilterChange::publishPolicy { providerBundleIdentifier, update }` through the existing load/ownership/save request. `update` is `macosFilterPolicyUpdate::publish { policy, fallback }` or `revoke { revision }`. It requires an existing socket-only configuration for that exact provider.

The helper preserves up to 64 unrelated vendor entries and writes only `org.unifinet.flowPolicy`. Configure disabled first, publish a validated policy with explicit fallback, then enable. Preference-save acknowledgement is not a provider-delivery acknowledgement.

Inside the signed extension, call `registerMacosManagedFilterProvider(expectedProviderBundleIdentifier, revisionFloor)` before system-extension mode. The expected identifier must equal the process's native bundle identifier. The provider subscribes to documented `filterConfiguration` KVO changes before its first read, then decodes and caches a bounded immutable policy.

There is no per-flow payload decoding, socket, network call or disk write. Managed mode rejects direct controller publication so it has one selected policy source. The previous direct-registration API remains available for hosts supplying their own trusted in-process authority.

Policy records are versioned binary data, at most5650 bytes/256 rules. They are not encrypted or signed by unifinet. Trust comes from Apple's managed configuration delivery and the authorized containing app; the host must authorize each requested change and must not put passwords/tokens in this record.

This does not protect against an administrator or code already executing in the trusted host/provider. Policy destinations persist in OS-managed preferences and should be treated as sensitive configuration.

A matching repeated record is idempotent only while its publication is still available. Revocation, malformed/missing/native-type-invalid records, foreign bundle scope or stale revisions withhold policy and drop subsequent new flows. Regrant needs a higher revision. A trusted nonzero revisionFloor rejects all publications at or below that floor after process restart; the host owns durable watermark restoration and must publish a newer revision before re-enabling a stopped provider.

Native notifications may coalesce and concurrent stale reads can withhold policy; no intermediate-update delivery or cross-process transaction guarantee is claimed. Already allowed flows remain outside this revocation guarantee.

Stop/disposal removes the observer and revokes only that provider instance. Missing policy fails startup rather than silently allowing traffic. `isRunning()` is lifecycle readiness, not policy availability or enforcement evidence. Signed native approval, KVO delivery/quiescence, restart and actual endpoint enforcement still need the Mac validation host.

## Explicit inbound flow evaluation

With firewall, `flowPolicy::evaluateInbound(remoteAddress, localEndpoint, protocol)` evaluates the existing bounded rule shape using the REMOTE source network and LOCAL destination service port. For example, network192.0.2.0/24 + TCP443 blocks inbound peers from that prefix reaching the local443 service, regardless of their ephemeral source port.

This is an explicit separate interpretation; the existing evaluate method, native controllers and encoded policy format retain their outbound contract. First matching rule index/revision are preserved. Known nonmatching endpoints allow; missing protocol/endpoints, unspecified addresses, zero local service port, multicast source or differing IP families return insufficientEvidence even with no rules.

Mapped IPv6 is not normalized; interface scoping and application identity are not inferred.

Keep inbound and outbound policies in separately authorized scopes with separate publication state. The existing binary record has no direction field: bind direction in your authenticated context and approval/action arguments; never replay a destination-rule snapshot into inbound source-rule enforcement just because decoding succeeds.

Do not pass an inbound interpretation to existing endpointBlocker replaceSubnets and assume equivalent inbound native rules. This pure method allocates nothing and installs nothing. Policy updates do not retract already allowed flows; native stateful/existing-flow behavior needs separate qualification.

On macOS with macosFilter, `evaluateMacosInboundFlow(&policy, &flow)` supplies the observed remote IP/local endpoint and strict TCP/UDP mapping from a borrowed provider callback. Known outbound callbacks return outOfScope, unknown direction or missing/nonnumeric/socket-incompatible evidence stays insufficientEvidence. macosFlowVerdict converts only definite allow/block outcomes; the host still chooses treatment of undecided flows.

The owned provider's current outbound evaluator is unchanged; use this explicit helper only in a host callback configured for inbound policy. Native signed inbound delivery/enforcement remains unqualified.

## Native transient inbound blocks

With firewall, `createTransientInboundBlocker()` creates a separate owned inboundBlocker. Call `replaceSourceSubnets(&rules)` with canonical subnetBlock values interpreted as REMOTE source network, LOCAL destination service port and TCP/UDP. Validation is shared with outbound rules; at most256, nonzero ports and no host bits.

Empty replacement removes this controller's blocks. The separate type exposes no outbound quota/application methods, keeping direction scopes distinct. Compiled discovery uses controlOperation::inboundBlock with networkNamespaceInputPackets or windowsAleReceiveAccept; compiled support is not authorization/runtime proof.

Linux uses a separate kernel-owned transient inet table with an input hook at priority0, source-address and destination-port matches, including loopback and existing packets. Scope is every local input interface/process in the creating network namespace; it does not filter forwarded traffic or distinguish a server connection from a reply destined to the selected local port.

It adds no conntrack-state exception. Windows uses a separate non-impersonated local WFP dynamic session with ALE_AUTH_RECV_ACCEPT_V4/V6, remote-address and local-port conditions. This covers native TCP accept/first UDP tuple authorization and native reauthorization behavior, not equivalent per-packet or established-flow control.

Multicast/fragment/IPsec/compartment/coexistence coverage needs native qualification. macOS returns Unsupported here; use its separately configured provider callback API.

Keep the object alive while enforcement is required. Replacement uses the backend's existing transaction handling; invalid input leaves old blocks intact, but native failure closes the owned context and can remove previous blocks. Drop requests native cleanup; Windows BFE rundown timing remains unqualified.

No auto-elevation, password prompt, service, persistent adoption, global flush or rollback is provided. Other firewall rules still apply after these blocks are removed.

For optional policy coordination, use an independently authorized inbound scope and bind that direction to the exact request/cryptographic context. A publish installer can call inbound.replaceSourceSubnets(policy.rules()) and revocation can explicitly replace with[]; doing this chooses removal rather than a fail-closed revocation policy.

The existing policy wire has no direction. Do not reuse an outbound scope's authority/approval/state for inbound source rules.

Native contracts: [nftables input/source/service selectors](https://netfilter.org/projects/nftables/manpage.html) and [Windows ALE receive/accept](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-layers).
