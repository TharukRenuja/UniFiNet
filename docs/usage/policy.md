# Policy and authorization

[Usage index](../usage.md)

## On this page

- [Recovering a policy revision after restart](#recovering-a-policy-revision-after-restart)
- [Authenticated encrypted policy checkpoints](#authenticated-encrypted-policy-checkpoints)
- [One-use policy approvals](#one-use-policy-approvals)
- [Interrupted policy publication](#interrupted-policy-publication)
- [Policy requests and durable revision records](#policy-requests-and-durable-revision-records)

## Policy publication and revocation

`control::flows::flowPolicyState` manages an in-memory validated policy for an authorized native-filter host. Default state has revision zero and no available policy. `publish(policy)` requires a strictly newer revision; rejected updates leave the current policy unchanged. `snapshot()` borrows the current immutable flowPolicy, or returns None.

None means unavailable policy and requires the host's explicit handling; it is different from an available empty-rule policy, which allows known outbound destinations under the existing evaluator.

`revoke(revision)` accepts the current or a newer nonzero revision, removes availability and retains the revision watermark. Repeating the same revocation is safe; same/older publications cannot regrant access afterward. Regrant requires a newer revision. Equal-revision revocation remains possible at u64::MAX, after which no newer publication fits this state's revision space. Zero and stale revocations fail without mutation.

The host must authenticate and authorize publication/revocation, serialize access and coordinate native callback verdict delivery. Use the borrowed snapshot with evaluateMacosFlow where applicable. This state neither installs/removes native rules nor re-evaluates previously admitted flows. It contains no locks, network/file operations, persistence or restart anti-rollback.

A fresh instance resets the watermark; the host must restore a trusted watermark (for example by revoking that revision before accepting updates) or establish a fresh authenticated authority lifecycle. Cached decisions do not remain current merely because their values are retained.

## Recovering a policy revision after restart

An authorized host can restore a trusted nonzero revision without restoring an active policy: create `flowPolicyState::default()`, then call `revoke(savedRevision)` before accepting publications. Older and equal publications remain rejected; a strictly newer validated publication is required to resume policy.

`snapshot()` remains None until then, so the host must apply its explicit unavailable-policy behavior. This also works for a saved revocation; `u64::MAX` remains exhausted rather than wrapping.

This sequence supplies no durable storage or authentication. The host must protect the saved revision against tampering and rollback, bind it to the correct policy authority, and synchronize recovery before accepting requests. Persist the new watermark durably before acknowledging a policy change, with explicit handling of storage failure and native enforcement ordering.

Never recover an untrusted client-provided revision or silently use zero after a failed storage read. A crash-safe storage/enforcement transaction still requires host implementation; this sequence alone is not persistent policy support.

## Portable policy records

With `firewall`, `flowPolicy::encode()` returns a versioned binary snapshot and `flowPolicy::decode(&bytes)` validates one. The format is independent of the operating system: 16-byte header plus 22 bytes per rule, at most 5648 bytes for 256 rules. Empty rules and nonzero revisions through u64::MAX are preserved.

Unknown versions return Unsupported; malformed, truncated, trailing or invalid-rule data returns InvalidData. Decode does not publish or install anything. The existing macOS managed-filter record retains its separate header/fallback/revocation semantics and unchanged rule bytes.

These bytes contain sensitive endpoint policy. Encoding provides no encryption, tamper detection, authority binding or rollback protection. Bound file/IPC reads before allocation, protect storage and transport, then authenticate the publisher and enforce the revision watermark before publication.

**Do not treat successful decoding as authorization.** Persistent storage, crash recovery and native enforcement ordering remain host responsibilities.

## Shared policy updates and restart checkpoints

With `firewall`, `control::flows::flowPolicyUpdate` represents `publish { policy }` or `revoke { revision }`. Its `encode`/`decode` methods use a separate versioned binary update format (16-byte header plus22bytes/rule, maximum5648bytes). A revocation has no rules and needs a nonzero revision.

This preserves the difference between unavailable policy and an active empty policy. Existing plain flowPolicy and macOS managed-filter record formats are unchanged.

`flowPolicyState::apply(update)` uses the existing publication/revocation guards; rejection preserves state. `checkpoint()` returns a bounded owned update, or None for uninitialized state. `flowPolicyState::recover(update, trustedRevision)` creates restart state only for a nonzero revision exactly matching a separately trusted revision anchor.

Both older and ahead-of-anchor records fail. An active publication can resume at its committed revision; a recovered revocation stays unavailable. Publication at the same revoked revision remains denied, including at u64::MAX. Authenticate the checkpoint and anchor before exposing recovered state to readers.

A recovered policy exposes read-only `rules()` and `revision()`. The host must select the correct native controller and scope explicitly, install/reconcile enforcement, and handle unavailable policy deliberately. A checkpoint contains outbound endpoint rules, not executable identity, cgroup lifecycle, quotas, native installation state or an administrator approval.

**Do not restore endpoint rules into a wider native scope merely because decoding succeeded.**

## Authenticated encrypted policy checkpoints

Optional `policySeal` enables `flowPolicyUpdate::seal(&key, binding)` and `flowPolicyUpdate::openSealed(&bytes, &key, binding)`. Key is a borrowed32-byte uniformly random secret, never a password. AES-256-GCM uses a fresh96-bit OS-random nonce; randomness failure returns an error. Header, nonce and a nonempty host-supplied authority/scope binding are authenticated.

Binding is1..4096 bytes and must come from trusted host configuration, not from the record/request being checked. Different keys/bindings and modified records fail authentication. Sealed records are49..5681 bytes; reject oversized file/IPC reads before allocating them.

Typical recovery is: authenticate/decrypt a stored update, obtain its independent trusted revision anchor, call `flowPolicyState::recover`, then reconcile the explicitly chosen native enforcement scope. Sealing/decryption performs no file I/O or native action. Successful decryption does not authorize a request, establish a user identity or prove freshness.

An attacker can replay a valid old ciphertext unless the anchor is protected against rollback; storing that anchor alongside attacker-replaceable ciphertext is insufficient. Mismatched checkpoint/anchor after a crash needs explicit reconciliation rather than resetting to zero.

The host owns OS-protected key custody, rotation, atomic file replacement, durable revision coordination and permissions. Never store the key beside the record or log plaintext/key bytes. Random nonces require a per-key usage/rotation policy; keep well below the96-bit birthday bound (for example, rotate before2^24 seals across all uses of a key).

The API does not enforce a global key counter. Use a dedicated policy key and a binding that distinguishes authority, profile and intended native scope. Choose a platform-specific key adapter where appropriate. The [private file backend](#private-policy-files) and [interrupted publication helper](#interrupted-policy-publication) provide building blocks.

The host still owns the independent revision anchor and native enforcement recovery.

Own temporary plaintext buffers and the cipher's supported internal state are zeroized on drop; decoded active policy and the caller's key remain live as requested. This is protection for stored/transmitted records, not against a privileged attacker or malware that can read the process/key.

The maintained cryptographic dependency's target/constant-time constraints still apply. The feature is opt-in and adds nothing to the default dependency tree.

## Private policy files

Optional `policyStore` adds `control::storage::openPolicyFile` for Linux, macOS and Windows. The following POSIX permissions apply to Linux/macOS. Pass an existing absolute directory owned by the current effective user with actual mode0700. The backend pins its directory handle, rejects a symlink at the final directory component, and retains an exclusive advisory `lock` file.

It checks actual ownership/modes, regular file type, single links and lock identity. On macOS, native handle checks also reject volumes that ignore ownership and any extended ACL entries; unsupported ACL queries fail closed. The host must protect parent-directory resolution and keep credentials/tree ownership stable.

Same-user malware or root can bypass advisory locking; this is not protection against an attacker who already has the key or process access.

Use `file.replace(&update, &key, binding)` and `file.read(&key, binding)`. The key stays external. Reads are bounded to5681bytes; authentication rejects changed ciphertext, wrong keys or scope bindings. Replacement exclusively creates `pending`, writes/syncs ciphertext, renames it over `policy`, then syncs the directory.

Both data and lock files require actual0600 permissions. A stale `pending` blocks updates and is preserved for explicit host reconciliation. Closing releases the lock and retains persistent files. No directory is created, existing permissions repaired, revision freshness inferred or native rule installed.

On native write failure, downcast the I/O error's detail to `policyWriteError`: `replacementMayBeVisible` means replacement was attempted and the new record may already be visible; `temporaryMayRemain` means cleanup of this call's pending file failed. Never blindly retry, infer rollback or remove the published policy on such an error.

Validation/sealing errors occur before writing and may have ordinary I/O error details. Successful fsync calls provide the filesystem/device's guarantees, not a verified power-loss guarantee; macOS stronger drive-cache flushing is not supplied.

Windows has the distinct native file contract below. OS key custody and coordinated recovery of the independent revision anchor/enforcement remain host work.

## One-use policy approvals

With `firewall`, `control::flows::policyApproval` holds process-local approvals after trusted host/native authorization. Construct one authority per trusted enforcement scope. `grant` binds a canonical host-supplied native principal, exact encoded publish/revoke arguments, current policy revision and expiry to a private `policyTicket`.

There are at most64 pending tickets, each valid for at most five minutes. Scope/principal must come from trusted host/native evidence, never unverified request claims.

`applyApproved` consumes a matching authority's ticket on its first attempt, including expired, stale or mismatched attempts, and applies only the exact authorized update to shared in-memory state. Replays fail; distinct authority instances cannot exchange tickets. `revokeAll` invalidates outstanding approvals.

Call it when native grants, caller lifetime or scope authority changes; changing policy state alone at the same revision does not invalidate tickets. Dropping a ticket leaves its bounded slot until expiry/revocation. Restart loses all approvals. Tickets are non-secret, non-serializable local handles, not transport credentials.

Any code allowed to call `grant` is trusted. The host must synchronize approval, durable anchor updates and native installation; success here does not install rules or authenticate/prompt a user.

## Windows account-bound policy key protection

Optional `policyKeys` provides `control::keys::protectPolicyKey(&key, trustedBinding)` and `unprotectPolicyKey(&blob, trustedBinding)`. Windows wraps a dedicated uniformly random32-byte policy key using current-user DPAPI with interaction forbidden; machine-wide protection is never selected.

Binding is1..4096 trusted bytes identifying authority/profile/scope. The opaque versioned blob is bounded to64KiB. No host file is created or named keychain item installed; the host chooses protected blob storage. DPAPI itself may initialize OS-managed profile state and profile/account credentials must be available.

The recovered key is returned in `Zeroizing<[u8;32]>`; owned intermediate plaintext/native buffers are cleared. Caller copies and OS-managed state have separate lifetimes. Authenticate the existing sealed policy with the recovered key before accepting recovery: DPAPI's documented corruption behavior means its success alone must not stand in for the policy's authentication.

This API neither authenticates a requesting client nor provides a trusted revision anchor, automatic key rotation, protection against same-account malware, or coordinated durable recovery. Account/profile migration and roaming must be qualified for the deployment. Linux/macOS currently return Unsupported with no plaintext fallback. [Microsoft DPAPI protection](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata), [unprotection and corruption limits](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptunprotectdata).

## Windows private policy files

`openPolicyFile` requires an existing local drive directory, an effective-user owner SID and a protected DACL allowing only that SID. Inherited, null or broader ACLs, remote volumes, non-disk devices and reparse components are rejected. Common directories allowing SYSTEM/Administrators are deliberately rejected rather than silently weakened.

The API does not create or repair directories. Provision a dedicated directory through trusted deployment code; do not change unrelated folder permissions to make the checks pass.

Native handle-relative component/file opens pin the final directory and avoid reparsing path components on later operations. The lock uses exclusive sharing; fixed pending creation refuses leftovers. Policy/pending/lock handles are checked for owner/ACL and regular single-link file requirements.

Ciphertext remains bounded and authenticated as on POSIX. Replacement writes and flushes a protected write-through pending file, renames it relative to the retained directory handle, then flushes the renamed file.

Windows directory-entry/power-loss durability is not promised. An attempted rename can leave ambiguous visibility; never delete the potentially published handle or blindly retry. The host must reconcile pending data, trusted revision anchors and native enforcement explicitly.

Windows source/native fixture builds pass; actual runtime qualification is pending.

## Guarded policy-file updates

`policyFile::apply(update, trustedRevision, key, binding)` reads/authenticates the current record, requires its revision to match the caller's independently trusted anchor, applies existing monotonic publication/revocation guards, and replaces the ciphertext while retaining the writer lock.

Revision0 permits bootstrap only when no policy file exists. Missing, replayed, wrongly keyed or mismatched records fail before replacement. It returns the new in-memory policy state only after persistence succeeds. Raw `replace` remains available for explicit host reconciliation.

This serializes cooperating writers, not compromised principals. The caller still coordinates its trusted anchor and native enforcement; the method cannot make those independent resources atomic. Failed writes may already be visible, and mismatched file/anchor after a crash must be reconciled explicitly.

## Explicit Linux Secret Service custody

Optional `policySecret` exposes asynchronous `control::secret::openSecretCollection(path, secretTransport::plain, timeout)`. Supply an existing direct collection path and explicitly opt into plain transport over the trusted current-user session bus. The adapter pins the already running provider's unique bus owner, checks its UID against the caller, and never activates a service, creates/unlocks a collection or runs a prompt.

A missing service or locked collection fails. The host must trust the bus address/daemon and provider.

`collection.createKey(&randomKey, trustedBinding, timeout)` sends a bounded dedicated key record with replace=false, returning an opaque live `secretItem`; `item.readKey(timeout)` reads through that retained connection/session/provider. No persistent lookup, exclusive naming or deletion is offered.

Duplicate attributes are legal in Secret Service. Bindings are non-secret metadata, limited to128 ASCII alphanumeric/period/underscore/hyphen bytes. A failed/late creation may have persisted an item; inspect `secretCreateError::creationMayExist` and reconcile rather than blindly retrying.

Plain transport is unencrypted, and D-Bus/native serialization buffers cannot be erased by this library. Own plaintext buffers and returned keys are zeroized. Provider encryption at rest, same-user malware isolation and external changes to item contents are not guaranteed. Authenticate the sealed policy with the recovered key.

The16KiB reply rejection occurs after zbus receives a message and is not a transport allocation cap. Deadlines are cooperative; no hard native/runtime timing guarantee is made. Private-bus fixtures verify wire exchange and failures without touching a real desktop key store; actual provider provisioning and integration remain unqualified. macOS Keychain is still pending.

## macOS named Keychain custody

Optional `policyKeychain` exposes `control::keychain::{createPolicyKey,readPolicyKey,deletePolicyKey}` with explicit trusted access group, service and account. Creation accepts a dedicated uniformly random32-byte key and uses exclusive SecItemAdd, never Update. macOS10.15+ uses only the Data Protection Keychain, non-synchronizable WhenUnlockedThisDeviceOnly items and authentication UI forbidden.

No signing, entitlements, unlock, prompt, legacy fallback or native network-policy installation is supplied. Missing entitlements/locked state remain native errors with redacted `keychainStatus::nativeStatus`.

Access group must be the exact entitled group; service/account UTF8 names are1..128 bytes and hex-namespaced. Metadata is not secret. Returned/owned buffers are zeroized; Security.framework and caller copies have independent lifetimes. Reads/deletes match the exact group and names. Named deletion has no expected-version check: the host must serialize the item lifecycle against other entitled writers and must never treat a prior read as a deletion identity guarantee.

Same-access-group or privileged attackers are outside this boundary. Authenticate recovered sealed policy independently. Operations can block without a hard deadline. Other platforms return Unsupported.

The native Keychain fixture is ignored by default and writes/deletes one uniquely named test item only when explicitly opted in through `unifinetKeychainProof=run` and the exact `unifinetKeychainGroup`. It needs an ordinary signed/entitled host and real macOS keychain; cross-compilation does not qualify it.

Production access-group provisioning, locked state and native lifecycle remain unverified.

## Interrupted policy publication

With `policyStore`, `control::storage::recoverPolicyState` reads separately bound committed and staged `policyFile` checkpoints. Supply the independently trusted nonzero revision and hold both writer locks while serializing anchor changes. It restores only an exact revision match, rejects ahead-of-anchor committed data and conflicting same-revision contents, and authenticates both present files.

A newer staged proposal is not committed merely because it exists. Use distinct authenticated bindings for the two roles and strictly new revisions for every publication or revocation.

This is checkpoint selection, not a transaction across storage, the revision authority and native firewall state. The host must stage durably before advancing its independent anchor, coordinate native installation, and promote the selected checkpoint explicitly. Missing/corrupt evidence fails recovery; there is no automatic rollback or implicit allow. Platform storage durability limits still apply.

`control::recovery::commitPolicy` coordinates an already-authorized update: validate both files, stage the update, invoke the host's trusted revision compare-and-swap, install the exact native policy, then promote the committed checkpoint. Every update needs a strictly newer revision, including revocation.

`restorePolicy` reinstalls the exact anchored checkpoint and promotes it without changing the anchor. A new commit refuses to overwrite staging when it is the only anchored checkpoint: restore first.

The host supplies synchronous callbacks and serializes all anchor/native writers throughout the operation. Anchor success must mean an independently durable compare-and-swap; installation success must mean the desired native state was applied, including revocation. Both callbacks must have their own platform-specific authorization and scope.

The coordinator cannot prove those promises. `policyRecoveryError.phase` identifies the attempted boundary, and its retained error preserves detail. Anchor errors may already have advanced the revision; installation errors may have partially changed enforcement; promotion errors may already be visible.

Reread the anchor and reconcile explicitly instead of blindly retrying or rolling back. No state is returned as available before native installation and promotion succeed.

Bootstrap requires trusted revision zero and both files absent. If its staging succeeds but the anchor remains zero, the preserved proposal blocks another bootstrap; restore also refuses zero. The host must explicitly inspect/reconcile that uncommitted proposal outside the coordinator. No automatic deletion, fallback policy or power-loss guarantee is supplied.

Native Windows/macOS qualification and production revision authority implementations remain pending.

For endpoint-only policy on Linux/Windows, a dedicated `endpointBlocker` can supply the coordinator's install callback: match `flowPolicyUpdate::publish { policy }` to `controller.replaceSubnets(policy.rules())`, and `flowPolicyUpdate::revoke { .. }` to `controller.replaceSubnets(&[])`. This explicitly removes only that controller's blocks on revocation.

Dedicate the controller to this one whole scope: replacement would erase its other rules, quotas or application/cgroup selection. Keep the controller alive while enforcement is needed, and create a fresh one after a native failure before restoration.

Linux namespace-wide packet blocking and Windows ALE authorization have different coverage; this does not create a macOS backend or a persistent/fail-closed native service.

## Policy requests and durable revision records

Policy requests (firewall): `control::flows::policyRequest` encodes a bounded UNFQv1 envelope (64..5696 bytes) containing a server-issued32-byte session ID, nonzero increasing u64 request ID and exact existing UNFU update. It contains no caller identity. It is not encrypted, signed or independently authenticated; place it inside an authenticated transport with a5696-byte frame limit.

`policyRequestSession::new(sessionId, nativePrincipal, trustedScope)` is one trusted host gate per authenticated connection. Generate a fresh unpredictable session ID with the host CSPRNG for every connection/restart and verify server identity before exchanging it; repeated IDs defeat cross-session replay isolation.

Principal/scope come from native connection/deployment evidence, never client claims. `admit` validates the envelope and monotonically increasing IDs, marks an admitted request and revokes superseded tickets. Malformed/replayed/wrong-session requests permanently close the gate: drop its transport too.

The gate keeps one active request. After fresh native authorization of `request.update()`, call `approve`, then recheck native principal/grant freshness and use `applyApproved`. Tickets bind exact session/request/caller/scope/update/revision and an application attempt consumes the active request; previous tickets cannot authorize later identical operations.

No response cache or automatic retry exists. On disconnect/grant change call `revoke` and close the connection.

This gate applies only in-memory policy. The trusted host must serialize native grant/revision checks through native enforcement and persistence, own secure endpoint installation, and define ambiguous delivery/crash/restart behavior. No durable replay watermark, OS prompt, cryptographic handshake, native per-message identity guarantee or global host service is supplied.

A Unix UID alone does not prove executable identity or protect against same-UID malware/descriptor transfer. Process-local approval tickets are never serialized.

`control::recovery::commitApprovedRequest` (policyStore,hostPolicy) connects an admitted request/ticket to the existing staged durable commit sequence. It consumes approval before file/anchor/native effects; memory publishes only after stage, independently trusted-anchor CAS, acknowledged native installation and promotion succeed.

All failures close the request gate. Validation failure preserves memory; once effects were attempted, memory publication is withdrawn at its old watermark. Error phases still describe potentially completed effects, never rollback. Reread the trusted durable anchor, reconcile with restorePolicy, then establish a fresh authenticated session before another mutation.

Hold native grant/scope/revision coordination and both file locks throughout. Bind files/key/anchor/native installer to the same host-owned scope. This does not supply OS prompting, deployment key custody, a durable anchor implementation, native installer, automatic rollback or power-loss guarantees beyond the existing storage contract.

`control::recovery::restorePublishedPolicy` withdraws the supplied in-memory snapshot before restoration, rejects a trusted revision below its current watermark, and publishes only after native installation and checkpoint promotion succeed. Failure leaves publication unavailable without decreasing the memory watermark.

Revoke/close request sessions first and retain the existing authority/file/native writer coordination. Absence still requires an explicit host decision; this function does not itself block traffic or supply an independent durable revision authority.

`control::revision::openRevisionFile` (`policyStore`) provides a fixed 57-byte encrypted deployment-epoch/revision record in its own existing private directory. It retains the same native writer lock and ownership checks as policy storage. Provision exactly once with `initialize(epoch, key, binding)`; ordinary startup calls `read`, and `NotFound` is a recovery failure rather than permission to initialize.

Epochs are nonzero 16-byte identifiers supplied by trusted provisioning; keys and authority/scope bindings also come from the host.

Use `advance(expected, next, epoch, key, binding)` in the `commitPolicy`/`commitApprovedRequest` anchor callback while retaining the revision handle, both checkpoint locks and native writer coordination. Advances are strictly increasing, compare against the authenticated stored revision, and report replacement uncertainty through the existing storage errors.

After any write error, reread and reconcile; successful replacement may precede the error. An exhausted `u64` revision cannot advance. This record can also custody a quota revision, using a separate directory and binding; it does not coordinate quota accounting itself.

This is local restart persistence, not hardware-backed rollback resistance. The deployment must keep the authority outside the checkpoint writer's restore/control boundary; restoring both from an older backup defeats detection. Same-principal or privileged replacement remains outside the protection provided by file ownership.

Linux/macOS sync the replaced file and directory; Windows retains its existing limitation on directory durability through power loss. No automatic epoch/key rotation, remote authority service, endpoint provisioning or native authorization is supplied.

For asynchronous grant/disconnect watchers, retain `policyRequestSession::revocationHandle()`. Its cloneable `policyRequestRevocation` can permanently close only that session from another task; it cannot approve or reopen it. Admission, approval and application check this shared state.

Keep native prompt cancellation and transport closure in the host. Revocation does not undo an operation already past its final check: serialize the final grant check, ticket consumption, persistence and native installation with host grant changes. The handle does not immediately erase pending ticket bookkeeping; session revocation/drop performs cleanup.

With `policySeal`, prefer `policyRequestSession::newRandom(nativePrincipal, trustedScope)`, which returns the gate and a fresh OS-random 32-byte session challenge. It reuses the existing secure byte generator and propagates entropy failure without a weak fallback. Send the challenge only on the authenticated connection after verifying server identity.

The original `new` remains available for independently generated challenges. Randomness does not authenticate a connection or supply native action authorization. The ordinary native policy verification group enables this constructor in its UID-authenticated framed Unix fixture.

Optional `actionAuth` exports `control::authorization::checkLinuxAction(sender, action, expectedAuthorityUid, timeout)`. Copy the numeric unique sender from the trusted system-bus request header; choose the action and expected polkit service UID from trusted deployment configuration, never client arguments.

Polkit may run under a dedicated account. The adapter opens the ambient system bus, pins the existing authority's unique owner, verifies its configured UID, checks caller liveness/UID, calls `CheckAuthorization` with no interaction and no extra details, bounds reply decoding, then rechecks authority ownership and caller liveness/UID.

One cooperative deadline covers the operation. Bus environment/configuration belongs to deployment trust. Missing authority is an error; no service activation, policy installation or prompt is requested.

The returned `authorized`/`challenge` fields and live bus-supplied `callerUid` are transient native evidence. They do not constitute an exact-argument ticket or durable grant: the host must map its native action to the exact admitted operation, coordinate fresh caller/grant checks and use the existing request approval gate before effects.

Timeout/drop stops waiting and may leave the noninteractive remote check completing; it installs no action and supplies no cancellation acknowledgement. Interactive desktop-agent qualification, OS policy deployment, grant-change subscriptions and Windows/macOS authorization adapters remain pending; other platforms return Unsupported. Native action result details are deliberately not exported.

With `actionAuth,hostPolicy`, trusted `linuxPolicyActions { publish, revoke, authorityUid }` joins native evidence to request approval through `approveRequest`. It validates session admission/principal and ticket lifetime first, selects the configured action from the actual update variant, performs the noninteractive native check, requires `authorized` (challenge is insufficient), and calls the existing exact request approval gate afterward.

A concurrent revoke is therefore checked again after the await. Initialize the session with `linuxBusPrincipal(sender, callerUid)` using trusted bus header/credential evidence, and pass that caller UID to `approveRequest`. The helper derives the same canonical principal before checking admission and requires the live bus-supplied UID from authorization to match before issuing a ticket.

Neither sender nor UID may come from request claims. Use that same canonical principal when applying or committing the ticket. The encoding is not an authentication token; bus restart requires a fresh connection/session. Serialize grants/revision/native installation as before. Polkit authorizes the action ID, not the wire arguments: exact-argument/session/revision binding is supplied by the one-shot ticket, not by a polkit prompt.

Deployment controls action policy, including any retained authorization. This adds no interactive prompt or enforcement.

## Interactive Linux authorization

`checkLinuxActionInteractive` has the same trusted sender/action/authority UID requirements and is only for an explicit user-triggered check. It requests polkit interaction on a fresh private system-bus connection. A deadline returns no approval and requests `CancelCheckAuthorization` using that same connection and pinned authority, allowing at most one additional second for acknowledgement.

A `TimedOut` error after check setup can retain `actionAuthorizationTimeout` with `cancellationAcknowledged`; earlier connection setup errors may have no such detail. Acknowledgement means cancellation was accepted, not that the desktop dialog has visibly closed. No native action or policy installation occurs.

Dropping an active interactive future schedules one bounded best-effort cancel task on the retained connection executor. Executor/process shutdown or transport failure can prevent acknowledgement; await the bounded check to observe timeout cancellation status. The fresh connection owns only one check, so its cancellation ID cannot collide with a sibling call there.

This does not automatically turn a native response into a request ticket: retain the canonical caller binding, fresh session/grant checks and exact operation approval before effects. Native GUI-agent execution remains pending; private fake-authority tests establish only the D-Bus request/cancellation lifecycle.

`linuxPolicyActions::approveInteractiveRequest` joins the user-triggered bounded native prompt check to the same exact-request ticket path as `approveRequest`. Both validate admission, canonical caller binding and lifetime before polling native work, require authorized evidence for the expected UID, then recheck the session before issuing a one-use ticket.

A revoke while waiting prevents a later successful native response from creating a ticket. Hosts may drop the future to request earlier bounded best-effort prompt cancellation; revoking the session alone does not immediately interrupt the prompt. Apply or durably commit the ticket with existing APIs and host grant/native-writer synchronization. No policy is installed by approval itself.

The custom request/approval helpers now require explicit `hostPolicy`; see [feature migration](../features.md). Basic firewall operations do not select that application-host integration.
