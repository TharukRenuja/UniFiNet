# Base SDK contract

Unifinet is a feature-selected SDK. This guide describes the consumer contract. Native support varies by platform. See [LICENSE](../LICENSE) for the scope of the SDK's MIT license.

## Feature selection

**The default has no external runtime dependencies.** It exposes shared measurement models, capability discovery and the default protocol/diagnostic modules. Enable native inspection, collection, control and protocol integrations explicitly. See [features](features.md) for required combinations and migration notes. Capability discovery reports compiled support, not native permissions or successful execution.

## Evidence and application responsibilities

**Keep unknowns visible.** Preserve the documented evidence basis, unknown fields, native errors, truncation and loss. Snapshot association is not lifetime ownership, candidate DNS/proxy planning is not effective application policy, and cooperative deadlines do not guarantee hard cancellation of native work. Each operation's documentation defines its scope.

### What the application owns

Applications own runtimes, service executables, installation, approval UX, trusted principals, authority/key provisioning and deployment policy. Enabled SDK helpers retain their validation and cleanup requirements.

**Control operations** require the caller's explicit scope and authorization; no automatic elevation or configuration is part of startup.

## Compatibility

Existing root re-exports and responsibility-based module paths are retained. `legacyAccounting` and `hostPolicy` remain explicit opt-ins as described in [features](features.md). Existing public struct fields and enum variants still require consumers to update literals and exhaustive matches when adopting earlier documented additions.

The recovery functions `commitPolicy`, `commitApprovedRequest`, `restorePublishedPolicy` and `commitQuotaReservation`, and `linuxPolicyActions`' two approval methods retain their argument lists. Their separate checkpoint, authority, identity and deadline arguments express existing caller obligations.

### WebSocket server callbacks

WebSocket server header callbacks retain Tungstenite's native callback and error-response types. Consumers choose Origin, authorization and subprotocol policy explicitly.

## Verification boundaries

Use [native validation](check.md) for setup and tests on your target platform. Compilation, ordinary runtime fixtures and privileged/driver/signed-provider qualification are separate evidence. A passing selected suite does not qualify every optional API or production lifecycle.
