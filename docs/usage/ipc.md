# Local IPC

[Usage index](../usage.md)

## On this page

- [Local client transports](#local-client-transports)
- [Local peer evidence](#local-peer-evidence)
- [Unix local-client admission](#unix-local-client-admission)
- [Windows pipe server permissions](#windows-pipe-server-permissions)

## Local client transports

Optional `localIpc` provides `protocols::local::connectLocal(path, timeout).await` on the caller's Tokio runtime (I/O and timers enabled). It returns `localStream`, a native Unix-domain stream on Linux/macOS or native byte-mode named-pipe client on Windows. Both implement Tokio `AsyncRead`/`AsyncWrite`; their native inspection methods remain platform-specific.

No runtime, background task, listener, payload, filesystem entry or log is created by connecting.

Unix endpoints must be absolute pathnames without NUL; non-UTF-8 bytes are preserved. Linux abstract sockets are not part of this pathname API. Windows accepts only a bounded `\\.\pipe\name` local namespace (case-insensitive `pipe`), rejecting remote/extended prefixes, NUL, empty or nested names.

Native UTF-16 units are retained. The client preserves Tokio's identification-only security QoS rather than granting impersonation-level access to its token. Pipe-busy, missing endpoint and access-denied errors remain native errors without hidden retries.

The timeout starts at first poll, is cooperative, and rejects late native completion. Dropping the future releases owned resources; neither cancellation nor timeout can undo a peer-observed connection. Synchronous Windows open calls or a stalled runtime may return late. Subsequent reads/writes need their own deadlines and message/byte limits.

This is a byte transport, without framing, encryption, reconnection, peer authentication or per-operation authorization.

`UnixListener` and Windows `named_pipe` native APIs are available for explicit server construction. This library does not choose production server permissions: Unix requires a protected parent directory and deliberate socket access policy; Windows requires a deliberate DACL and local/first-instance policy.

Neither a socket pathname nor pipe name authenticates the server, and client peer identity is not authorization. Authenticate before sending secrets or privileged commands. No endpoint unlink/permission changes or stale-path replacement is performed automatically.

### Local peer evidence

With `localIpc`, `protocols::local::inspectLocalPeer(&stream)` returns tagged `localPeer` evidence without reading identity fields from a message. Unix streams return `unixCredentials { userId, groupId, processId }` through native peer credentials; a missing/zero native PID remains `None`, negative PID is rejected.

This works on the client and accepted server stream. Linux uses the maintained Tokio `SO_PEERCRED` reader; macOS uses its native `getpeereid`/effective-peer-PID reader. The calls can describe connection/listener-time credentials, with native namespace scope, rather than the credentials of each later message sender.

Windows client streams return `windowsPipeServerProcess { processId }`. For an explicitly configured connected Windows server pipe, `inspectLocalClient(&server)` returns `windowsPipeClientProcess { processId }`. Both query native pipe handles and preserve native errors; zero returned PID is invalid.

A Windows server must reject remote clients in its configuration; this inspection does not prove locality, a SID, session, token rights, signature or process lifetime. It performs no impersonation or process/token opening.

The result is evidence for an application policy, not authorization. Unix credentials can survive peer exit; a PID can be reused, and handles can be inherited/transferred. Opening that PID later does not establish that it is still the original peer. Do not grant privileged operations based only on message claims, a PID, the connection name, or an executable-path snapshot.

Apply explicit native user/token policy and per-operation authorization in the host.

## Unix local-client admission

With localIpc on Linux/macOS, acceptLocalUser(&listener, &allowedUserIds, timeout) accepts at most one Unix-stream connection, reads native peer credentials and returns the stream plus the checked localPeer only if its native UID is allowed. It reads no application bytes. Empty lists, more than256 entries, reserved u32::MAX UIDs and invalid deadlines fail before accepting.

UID0 is not implicitly trusted. A denied connection is dropped with PermissionDenied; the caller's listener remains usable. There is no hidden rejection loop, grant store or approval prompt.

The UID list must come from trusted host policy, not from a connecting client's claimed identity. Native UID scope follows namespaces/mapping; different host identities can map to shared/overflow IDs. Connection credentials do not establish the current writer of every message after descriptor transfer, executable identity, process lifetime or authority for a privileged action.

Apply separate per-action authorization and revocation rules. PID evidence remains optional and is not used for admission.

The application still creates its listener in a protected directory with suitable ownership/permissions. This helper does not bind, chmod, unlink or install an endpoint. Deadlines are cooperative; synchronous credential queries can finish late, and late connections are dropped. Caller cancellation cannot retract a kernel-observed connection.

The compiled localUserAdmission capability is separate from localIpc: Windows currently reports notImplemented because its existing named-pipe PID evidence is not a verified user token.

Linux native tests verify denial/peer close, explicit UID allow, invalid policy/deadline, timeout/cancellation and later listener reuse. macOS library sources and Windows existing local-client test sources compile; macOS native execution and Windows token-based admission remain pending. Run tests/native/admission.sh on Linux/macOS for the prepared ordinary-user fixture; it uses a private temporary directory and no elevation.

## Windows pipe server permissions

With `localIpc`, Windows exports `protocols::local::createWindowsLocalServer(path, principalSid)`. Supply a trusted, explicit numeric Windows SID and a bounded local `\\.\pipe\name` path. The caller's Tokio runtime must have I/O enabled. Creation uses a protected DACL with one read/write allow entry, non-inheritable handle, remote-client rejection, first-instance refusal and a maximum of one instance.

No default or inherited pipe permissions are used. Native parsing validates the SID; errors remain native errors. The returned native server still needs a connection deadline and bounded authenticated application protocol.

Choose an individual account or logon SID when policy requires that scope. A group or well-known SID grants every matching token access; the function does not determine whether a caller-supplied SID is suitably narrow. An admitted user can still run untrusted software. Read/write permissions include the native pipe-instance access bit; the one-instance limit and collision refusal prevent this helper from joining an existing pipe name, but do not establish server identity for clients or prevent name replacement after all handles close.

The object owner and administrators retain native security-control powers. This is kernel access control, not administrator approval, per-request token inspection, executable verification or action authorization. Keep privileged operations separately authorized.

Run `tests/native/admission.ps1` under an ordinary Windows account. It supplies the current SID to an explicitly ignored fixture covering successful access, NULL-SID denial, malformed native SID refusal, duplicate creation and handle-release/recreation. The fixture is source-checked here; native Windows enforcement remains unverified until that gate runs.

## Windows pipe request-token evidence

With `localIpc`, `inspectWindowsLocalClientToken` returns an owned native `TOKEN_QUERY` handle. It uses the security context of the last message read, not a reopened PID. Read a bounded request first; prevent concurrent readers, disconnect/reconnect and read-ahead across requests before inspection.

Host policy must authorize that exact request using trusted rules; token inspection itself grants nothing. Native token information can be queried through the returned handle. Unix credential evidence remains unchanged.

The synchronous helper refuses preexisting thread impersonation and restores the thread before returning either a token or native query error. It aborts the process if restoration fails, because continued work under the client's identity is unsafe.

Use a supervised host process and do not infer server authentication, executable identity or per-message attribution beyond the native last-read contract. No asynchronous work or payload reads occur inside inspection.

## Explicit macOS pipe administration

With `queueControl`, `configureMacosPipe(timeout, macosPipeRequest { pipeId, rateBitsPerSecond, delayMillis })` and `removeMacosPipe(timeout, pipeId)` administer a caller-reserved global dummynet pipe through the installed `/sbin/dnctl`. Caller must already be privileged, reserve/own that exact pipe ID and serialize native administrators for its entire lifecycle.

Configuring an existing ID can overwrite its configuration; this is not an exclusive-create or owned-handle abstraction. IDs are1..65535, rate1..i32::MAX bits/second, delay0..60000milliseconds; other pipe parameters use native defaults. No allocation, ownership discovery or automatic Drop cleanup is supplied.

The host must own/configure the PF packet selectors separately. These functions never load PF rules or globally enable, disable or flush anything. Pipe configuration alone does not route traffic through it and successful command exit does not verify effective rate or readback. Fixed arguments avoid shell parsing, the tool is checked for root ownership and safe mode, and child stdio/environment are restricted.

After spawning, failure/timeout may follow an applied change; inspect `macosShapingError` rather than inferring rollback. Child termination/reaping and native calls can outlast the requested timeout. Remove owned selectors before removing their pipe and ensure no foreign rule has acquired the ID.

Native macOS dummynet behavior, PF integration and measured shaping remain unverified; full managed shaping is still incomplete.

## Verify a Unix server UID

`protocols::local::connectLocalUser(path, expectedUserId, timeout)` (localIpc, Unix) connects and verifies the native server UID before returning `(stream, peer)`. The expected UID is trusted deployment policy; root requires explicit UID0. It sends/reads no application payload and drops mismatched or late connections.

Invalid UIDu32::MAX/zero or unrepresentable timeout fail before connection. One cooperative deadline spans connect/inspection; native calls can return late. This does not verify executable/signing identity, protect endpoint installation, defeat same-UID malware/descriptor transfer, or authorize actions.

UID evidence is namespace-native. Use native Windows token/process/signing verification separately; no UID-to-SID equivalence is inferred.

## Private listeners and Windows pipe owner evidence

On Linux/macOS, `protocols::local::bindPrivateLocal(path)` (`localIpc`) binds a new listener inside an existing effective-user-owned directory with mode exactly0700. It opens the final parent without following a symlink, checks native ownership/mode, binds without deleting any occupied pathname, and checks the parent identity again. macOS also reuses storage's extended-ACL and volume-ownership checks.

The host controls and serializes the entire directory hierarchy; same-UID/privileged mutations remain outside this boundary. The returned listener works with `acceptLocalUser`. This owner-only directory is intended for private same-account endpoints; it does not provision cross-UID access for a root daemon.

No directory, ACL or socket mode is changed; socket mode follows the process umask inside the protected directory. No pathname is automatically unlinked, including after listener drop. The host must deliberately reconcile its own stale endpoint before a later bind. A failed post-bind directory check can leave a created pathname; inspect it before retrying or cleanup.

This avoids deleting an occupied endpoint automatically. Peer identity and per-action authorization remain separate requirements, and this is not a production service installer.

Windows `localIpc` exports `inspectWindowsLocalOwner` for canonical SID evidence from the connected pipe object's security descriptor, and `connectWindowsLocalOwner(path, expectedOwnerSid, timeout)` to compare that owner before returning a stream. Configure the expected canonical SID from trusted deployment.

The helper validates bounded numeric SID syntax before connecting, uses the existing local-only pipe pathname validator, performs no payload I/O, and drops the connection on mismatch, query failure or late completion. One cooperative deadline spans connection and the synchronous owner query; native blocking can exceed the waiting bound.

Reading owner evidence requires READ_CONTROL on the opened pipe handle; failure is an error, not a PID fallback. This is the pipe object's owner, not the current server process token, code signature, service identity or future writer. Same-owner malware, privileged ownership changes and transferred handles need stronger host policy.

Owner changes after inspection remain possible. The creator's default token owner may be a group rather than the user SID, so provision the expected object owner deliberately. Existing per-request token/action checks remain required.
