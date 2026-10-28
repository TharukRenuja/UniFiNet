# Optional SDK integrations

Unifinet supplies networking primitives. Applications choose and own service executables, installation, updates, approval UX, trusted-client policy and deployment secrets. No service is installed automatically.

## Host policy integration

Enable `hostPolicy` to use `policyApproval`, `policyTicket`, `policyRequest`, `policyRequestSession`, and `policyRequestRevocation`. Existing import paths under `control::flows` are preserved. This feature enables `firewall`, but enabling `firewall` does not enable the host request protocol.

- Native firewall operations, flow evaluation and policy records remain available with `firewall`.
- Encrypted checkpoints and ordinary commit/restore remain available with `policyStore`.
- `commitApprovedRequest` requires `policyStore,hostPolicy`.
- Native polkit checks remain available with `actionAuth` alone.
- `linuxPolicyActions` and its request approval methods require `actionAuth,hostPolicy`.

Consumers previously using the request/ticket helpers through `firewall` or `policyStore` must explicitly add `hostPolicy` to their Cargo dependency features. The request format, operation validation, caller checks, expiry, revocation and one-use behavior are unchanged. Applications using their own authorization or IPC do not need this feature.

No security checks are optional inside an enabled helper. Host integration is optional; validation and cleanup are not.
