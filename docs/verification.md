# Local protocol verification

Run these from a checkout with Rust and its platform linker installed, under an ordinary account:

- Linux/macOS: `sh tests/native/protocols.sh`
- Windows PowerShell: `./tests/native/protocols.ps1`

The gate combines numeric OS resolution, explicit numeric TCP diagnostics, async TCP acceptance/connected UDP, TLS, SMTP, IMAP, MQTT3/MQTT5, strict/concurrent framing and local IPC fixtures in one build. It binds temporary loopback ports and local endpoints, uses disposable fixture credentials/certificates, and creates no permanent service or network policy. Dependencies may need downloading on the first run; pass `--offline` after they are cached. Native certificate verification follows OS trust policy. Run in a development environment without sensitive logs: native protocol trace output can expose fixture messages, and real application logs must never capture credentials.

A passing gate proves the selected local scenarios on that machine. It does not establish remote-server interoperability, memory-pressure behavior, privileged collection/enforcement, installation or complete OS parity. An ignored internal child fixture is invoked by its parent; it is not an omitted independent scenario. The Windows SID policy test is separate: run `./tests/native/admission.ps1` under an ordinary account. macOS SDK/signing/entitlement checks for native adapters are also separate.

Record OS/build, Rust version, commit, exact command and full result when handing results back. A compilation check is not a native test pass. Linux execution has been checked during development; Windows/macOS must run these gates locally before their protocol behavior is considered verified.

For the optional pinned-key SSH connector, run `sh tests/native/ssh.sh` or `./tests/native/ssh.ps1` separately. These fixtures use a disposable in-process server with deterministic test keys, never a host shell or real account. They verify changed-key rejection before authentication, fixture-only explicit authentication, unsolicited agent-channel rejection and socket shutdown during stalled key exchange. SFTP has its own gate below. Host certificates, general task-lifecycle guarantees and wider interoperability need additional qualification.

SFTP uses a separate gate: `sh tests/native/sftp.sh` or `./tests/native/sftp.ps1`. It includes the SSH trust checks and bounded in-memory SFTP fixture, with no host filesystem exposure. SFTP cases cover a binary roundtrip, explicit file-close acknowledgements, missing paths, subsystem denial, initialization timeout/cancellation and rejection of an oversized packet header without waiting for its body.

Explicit FTPS has its own gate: `sh tests/native/ftps.sh` or `./tests/native/ftps.ps1`. It checks control-channel security and cleanup, encrypted binary upload/download, passive data connections pinned to the control peer, final transfer acknowledgements and rejection of a trusted data-channel certificate for the wrong name. Fixtures use disposable loopback TLS certificates and no host files. Interrupted transfers, buffered TLS upgrade behavior and wider server interoperability remain unqualified. A failed data TLS handshake can occur after the server receives a transfer command; failure does not imply no remote effect.

For the macOS content-filter bridge, `sh tests/native/filter.sh` checks the Swift and Objective-C Apple SDK fixtures, type-checks the native Rust bridge and runs the library and shared flow-policy tests, then executes the data-only flow-policy consumer example using the dependencies cached by those checks. Run as an ordinary user with Xcode command-line tools and Rust installed. Its output includes the macOS build, kernel/architecture, Rust toolchain and Git revision (marked dirty for tracked edits when Git metadata is available); retain this output with the test results. The script creates no bundle, installs/activates nothing and proves no enforcement or native callback behavior. This gate still needs execution on macOS with a real Apple SDK; provider installation and firewall control remain unimplemented.

The shared flow-policy evaluator has a separate data-only gate: `sh tests/native/flows.sh` or `./tests/native/flows.ps1` on Windows. It runs the policy integration tests and self-checking consumer example without opening sockets, installing rules or requiring administrator access. Native enforcement and provider behavior are separate checks.

For the opt-in Windows ETW lifecycle and IPv4 UDP decoder proof, follow [Windows traffic proof](trace.md). It covers build/run commands, ownership, decoding, measurement/loss semantics and actual verification limits. The default only compiles; native execution requires explicit `-run` in a disposable Windows VM.
