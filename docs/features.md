# Optional SDK integrations

Unifinet supplies networking primitives. Applications choose and own service executables, installation, updates, approval UX, trusted-client policy and deployment secrets. No service is installed automatically.

See the [base SDK contract](base.md) for compatibility decisions and verification boundaries.

`trafficObserve` also provides a separately opened Linux [successful-exec source](executions.md), with cgroup-subtree scope and explicit diagnostic/session limits. It does not automatically enable executable-bound policy. `inspectionOperation::executionObservation` reports its compiled support.

Add `processInfo` for the separately opened pidfd-associated exec source and `inspectionOperation::processExecutionObservation`. It owns one retained process binding and preserves startup-unknown/task-loss semantics; it does not silently join PID/start fields or create an enforcement grant.

## Host policy integration

Enable `hostPolicy` to use `policyApproval`, `policyTicket`, `policyRequest`, `policyRequestSession`, and `policyRequestRevocation`. Existing import paths under `control::flows` are preserved. This feature enables `firewall`, but enabling `firewall` does not enable the host request protocol.

- Native firewall operations, flow evaluation and policy records remain available with `firewall`.
- Encrypted checkpoints and ordinary commit/restore remain available with `policyStore`.
- `commitApprovedRequest` requires `policyStore,hostPolicy`.
- Native polkit checks remain available with `actionAuth` alone.
- `linuxPolicyActions` and its request approval methods require `actionAuth,hostPolicy`.

Consumers previously using the request/ticket helpers through `firewall` or `policyStore` must explicitly add `hostPolicy` to their Cargo dependency features. The request format, operation validation, caller checks, expiry, revocation and one-use behavior are unchanged. Applications using their own authorization or IPC do not need this feature.

No security checks are optional inside an enabled helper. Host integration is optional; validation and cleanup are not.

## Legacy JSON accounting

Enable `legacyAccounting` for `observationCore`, its original root re-export, and `observe::accounting`. The JSON methods and record behavior are unchanged. Run the example with `cargo run --locked --offline --features legacyAccounting --example usage`.

Typed `counterSample`, `measurementContext`, timestamp/session validators, and their root names remain available without this feature under `observe::measurement`. Native collectors use those typed models and do not enable the JSON engine. With legacyAccounting enabled, `observe::accounting` re-exports the same types for compatibility.

The default build has no normal external dependencies. Optional Linux firewall support still selects serde_json because libnftables uses JSON; JSON is not removed from operations that need it. Tests also use serde_json as a development dependency, which does not add it to a consumer's default normal dependency graph.

## Existing opt-in helpers

- Native authorization/prompt adapters: `actionAuth`; request orchestration additionally requires `hostPolicy`.
- macOS report transport/server: explicit `macosXpc,macosFilter` combination and explicit constructor calls. Basic XPC can be used separately.
- Encrypted policy files: `policyStore`.
- Native key custody/wrapping: `policyKeys`, `policySecret`, or `policyKeychain`.

These helpers do not prescribe a service installer, global user roles, product storage retention or approval UI. Keep native permissions, resource cleanup and validation intact when selecting features. Moving service deployment to consumer guidance does not waive qualification of native code shipped by the SDK.

macosFilter report compatibility: process capture is explicitly enabled per subscription with enableProcessEvidence. Pages with that evidence use UNFR version2; updated decoders read versions1/2, old peers reject2. Default records retain version1 encoding. The maximum supported page is now828448 bytes. The new optional processes field is on the existing non-exhaustive report model. Update native report consumers before opting in.

packetInfo adds explicit `packetFormat::ieee80211` and `packetFormat::radiotap` layouts for unencrypted, unfragmented 802.11 data carrying RFC 1042 LLC/SNAP IP. Native capture recognizes DLT 105/127. These variants do not parse radio metrics, management/control frames, encrypted payloads, fragments or A-MSDU. Existing exhaustive matches need the new variants; no dependency/default-feature changes.

firewall adds a separate inboundBlocker/createTransientInboundBlocker with explicit source/local-port replacement. New controlOperation::inboundBlock and nativeScope::networkNamespaceInputPackets/windowsAleReceiveAccept enum variants require downstream exhaustive matches to be updated. No new dependencies/default features; native scope differences and runtime gates remain explicit.

With `routeInfo,topology`, `system::routes::listObservedRouteGraph` brackets the route/next-hop graph read with native invalidation evidence. It reports queued changes, loss/resync requests, and unsupported next-hop watchers. A clean notification interval is not an atomic snapshot or proof that the kernel view did not change.

With Linux `systemDns`, the NetworkManager split-DNS candidate planner applies explicit duplicate-domain priority and negative-parent shadowing rules. A raw priority of zero remains unresolved and retains possible candidates; this is not a winning-resolver prediction.
With Linux `systemDns`, `planNetworkManagerDefaultDnsEntries` orders aggregate `dns=default` entries by priority and reports negative-priority exclusion; equal priorities retain input order, and server fallback remains resolver-owned.
