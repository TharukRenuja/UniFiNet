# Base SDK contract

Unifinet 0.1.0 is an unpublished, feature-selected SDK. This base describes the existing API contract for consumers; it does not declare a stable release or equal native support on every platform. Licensing and final release qualification remain open.

The dependency-minimal default exposes shared measurement models, capability discovery and the default protocol/diagnostic modules. Enable native inspection, collection, control and protocol integrations explicitly. See [features](features.md) for required combinations and migration notes. Capability discovery reports compiled support, not native permissions or successful execution.

Preserve the documented evidence basis, unknown fields, native errors, truncation and loss. Snapshot association is not lifetime ownership, candidate DNS/proxy planning is not effective application policy, and cooperative deadlines do not guarantee hard cancellation of native work. Each operation's documentation defines its scope.

Applications own runtimes, service executables, installation, approval UX, trusted principals, authority/key provisioning and deployment policy. Enabled SDK helpers retain their validation and cleanup requirements. Control operations require the caller's explicit scope and authorization; no automatic elevation or configuration is part of startup.

## Compatibility review

Existing root re-exports and responsibility-based module paths are retained. `legacyAccounting` and `hostPolicy` remain explicit opt-ins as described in [features](features.md). Existing public struct fields and enum variants still require consumers to update literals and exhaustive matches when adopting earlier documented additions; this review makes no new layout, signature or wire-format changes.

The recovery functions `commitPolicy`, `commitApprovedRequest`, `restorePublishedPolicy` and `commitQuotaReservation`, and `linuxPolicyActions`' two approval methods retain their argument lists. Their separate checkpoint, authority, identity and deadline arguments express existing caller obligations. Item-level Clippy expectations record this compatibility choice; they do not disable validation or relax other lints. No additional context object or alternate API is introduced solely to meet an argument-count heuristic.

WebSocket server header callbacks retain Tungstenite's native callback and error-response types. Consumers choose Origin, authorization and subprotocol policy explicitly. Changing or boxing that native return type would change the callback contract.

## Verification boundaries

Use [native validation](native.md) for ordinary-user setup and named checks, and [CI](ci.md) for the six native build/test targets. Compilation, ordinary runtime fixtures and privileged/driver/signed-provider qualification are separate evidence. A passing selected suite does not qualify every optional API or production lifecycle. A base release still needs its recorded release checks and licensing decision; the broader networking roadmap continues independently.
