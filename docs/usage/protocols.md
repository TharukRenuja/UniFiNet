# Transports and application protocols

[Usage index](../usage.md)

## On this page

- [TCP and UDP](#tcp-and-udp)
- [TLS](#connect-a-tls-stream)
- [QUIC](#quic)
- [HTTP and WebSocket](#http-and-websocket)
- [SSH and file transfers](#ssh-with-an-exact-trusted-host-key)

## TCP and UDP

`protocols::tcp::connectTcp(address, timeout)` opens a numeric TCP destination and sets per-operation read/write deadlines. `protocols::udp::bindUdp(address, timeout)` binds a local UDP socket with the same deadline policy. Both reject zero timeouts and preserve `std::io::Error`. They return standard Rust sockets, so standard read/write, shutdown, local/peer address and datagram operations remain available without duplicate APIs.

Timeouts apply to individual operations, not an entire conversation. Neither function resolves host names; keep blocking name lookup separate. UDP `connect` selects a peer/filter; it does not prove reachability or establish a reliable session.

Callers choose bind addresses explicitly; binding a public address may expose a listener. TCP listener creation remains the standard `TcpListener::bind` API.

## HTTP and WebSocket

Enable only the integrations your application needs:

```toml
unifinet = { path = "/path/to/unifinet", features = ["http", "websocket"] }
```

`protocols::http` exposes reqwest's native APIs and errors. `createClient(timeout)` creates a reusable async HTTP/HTTPS client; the caller supplies a Tokio runtime. `createBlockingClient(timeout)` serves blocking worker threads. Both set request/connect deadlines and retain TLS certificate validation and system proxy defaults.

Use the exposed native builder for custom roots, redirect/proxy policy or other options. HTTP error status codes require `error_for_status` when they should fail the operation. Responses are streamed; callers must limit downloaded body size rather than collecting arbitrary bodies into memory. Never disable TLS validation to work around a certificate error.

`protocols::websocket` exposes tungstenite's native handshake, client, server and message APIs, including TLS for wss URLs. Pass `boundedConfig()` to config-aware APIs to limit messages to 4 MiB, frames to 1 MiB and the write buffer to 4 MiB. The limits are not automatically applied when calling upstream default constructors.

Set I/O deadlines on the underlying stream; the convenience hostname connection path does not provide an overall DNS/connect/handshake deadline. An upgraded socket alone does not implement application authentication, reconnect logic or message schemas. Native blocking WSS convenience constructors also require a configured Rustls crypto provider; this library does not install a process-global provider.

Use the explicit-config `openSecureClient` helper below rather than assuming native-root support alone initializes cryptography.

Dependency API names remain unchanged. Project-owned helpers use camelCase. Standalone TLS, QUIC and HTTP/3 APIs require their separate features. Optional `websocketAsync` adds caller-stream async handshakes described below. No protocol client runs at library startup.

Run local protocol checks with `cargo test --all-features --offline`. They use loopback servers and a test-only CA to check HTTP exchange/timeouts, HTTPS trust acceptance/rejection, TCP/UDP I/O and WebSocket message limits. They do not install certificates or contact public services.

## Connect a TLS stream

Enable `tls`. Build a reusable `Arc` around `protocols::tls::createTlsConfig()` for system certificate verification, then call `connectTls(address, serverName, config, timeout)` inside a Tokio runtime with networking and timers enabled. **The numeric socket address selects the destination**; the separate DNS name or IP identity is authenticated by TLS.

DNS identities must use the native parser's accepted ASCII form (perform any required IDNA conversion before calling). Invalid/empty/oversized identities or zero/unrepresentable deadlines fail before connecting.

The helper's cooperative deadline spans numeric TCP setup plus TLS handshake. It performs no target hostname lookup, retries, plaintext fallback or application exchange. Timeout drops the owned in-progress connection; dropping the pending future also cancels library-owned connection work. Certificate errors remain TLS I/O errors and native TCP errors retain their native code. A late handshake result is rejected rather than returned as success.

System trust setup is synchronous and happens separately when creating the configuration. Certificate verification follows the caller's native trust context: a service account may differ from the desktop user. Platform verification can perform native network/cache/revocation operations, and synchronous crypto/OS verification or a stalled runtime can delay return beyond the requested deadline.

This is cooperative cancellation, not a guarantee that OS background verification work can be recalled or interrupted.

The returned Tokio Rustls stream uses ordinary async I/O. Subsequent reads/writes need their own cancellation, deadlines and message/body size limits; the initial handshake timeout does not apply to the entire session. The helper connects directly rather than interpreting system proxy/PAC settings or performing STARTTLS negotiation.

Native Rustls and Tokio Rustls APIs remain re-exported for ALPN, private roots, client certificates, servers and upgrades; the caller owns any replacement TLS policy. The default factory uses an explicit AWS-LC provider, safe protocol versions, platform certificate verification and no client certificate, without installing a process-global crypto provider or changing OS trust.

## Accept TLS on an existing connection

With `tls`, call `protocols::tls::acceptTls(socket, config, timeout)` on an already accepted Tokio TCP stream. The caller provides an Arc<rustls::ServerConfig> with certificates, private keys, ALPN and client-certificate verification policy. No listener, key loader, certificate provisioning or background runtime is created.

No authentication defaults are substituted. A configuration without client authentication does not identify the remote user; application authorization remains the caller's responsibility.

The helper consumes the socket. Failure, cancellation, invalid timeout or deadline expiry drops it. The cooperative deadline starts at this call, excludes time waiting for TCP acceptance, and does not bound later application I/O. Synchronous crypto or custom callbacks may overrun it; late successful results are rejected.

The returned native server TLS stream retains access to negotiated ALPN and peer certificates. TLS errors remain native I/O errors, with no plaintext fallback.

## QUIC

Enable `quic` for Quinn 0.11.12 on a caller-owned Tokio runtime. This feature includes the existing TLS support, with Rustls/AWS-LC and native certificate verification. `protocols::quic::createQuicConfig()` builds system-verifying defaults without client certificates or an implicit application ALPN policy.

Trust setup is synchronous and outside connection deadlines. For custom ALPN, private roots or client certificates, configure Rustls explicitly and convert it with Quinn's native crypto configuration APIs. Native Quinn APIs remain available through `protocols::quic::quinn`.

`connectQuic(&endpoint, numericAddress, serverName, clientConfig, timeout)` completes a handshake using an explicitly supplied native configuration. Its verification policy remains the caller's responsibility. `acceptQuic(incoming, timeout)` completes a single incoming handshake using the endpoint's configured server/client-auth policy.

Neither function binds an endpoint, loads certificates, sends application data, enables 0-RTT or performs target DNS lookup. Native certificate verification can perform OS network/cache operations. Deadlines are cooperative and synchronous crypto/native work can run late. Invalid/overflowing deadlines fail explicitly; incoming attempts are consumed and refused on invalid input.

The returned native connection supports streams and datagrams according to caller transport settings; their limits and deadlines are separate. Timeout/cancellation drops only the pending attempt and preserves endpoint usability, but native drivers and protocol closing/draining can continue.

Callers own endpoint lifetime, connection close and bounded `wait_idle` handling. Native connection/setup errors are retained as `io::Error` sources. Quinn's existing I/O conversion preserves native timeout/reset/abort classifications; wrapper deadline errors are `TimedOut`. The `quic` feature alone does not add HTTP/3; the separate `http3` feature provides that bridge.

Only private loopback runtime behavior is verified here; Windows/macOS execution, hostile-peer resource behavior, migration, loss recovery, datagrams and client-certificate exchange remain pending.

### Bounded HTTP response bodies

With `http`, call `protocols::http::readBody(response, maxBytes, timeout).await` or `readBlockingBody(response, maxBytes, timeout)` instead of collecting an unlimited response. Both consume the response and return bytes only on complete success. Oversize bodies return `InvalidData`, including unknown-length/chunked bodies that exceed the limit while streaming; a reported size hint is only an early rejection opportunity.

Zero bytes permits an empty body. Partial data is discarded on failure, and fallible allocation errors remain explicit. Native read errors keep their source. Neither helper rejects an HTTP error status, parses text/JSON, writes logs or persists data; inspect status/headers before transferring response ownership.

The explicit timeout covers body collection starting at the helper call, separately from request/connection timeouts. Async reads use the caller's Tokio runtime and a cooperative whole-body deadline. Blocking reads check elapsed time before and after each native read; a native read can finish late, so configure client I/O timeouts and use a worker thread.

Zero/overflowing timeouts are invalid. The byte budget limits collected bytes returned by reqwest, potentially already decoded according to native client features. It does not cap reserved vector capacity, native transport/decompression buffers, codec work or total process memory. No partial body is returned after a late native completion.

Reqwest's HTTP/3 path remains disabled because it requires an application-wide experimental compiler opt-in. The separate `http3` feature below uses h3 directly and needs no such flag.

### Direct HTTP/3

Enable `http3` for pinned h30.0.8/h3-quinn0.0.10 over the existing QUIC/TLS features. `protocols::http3::createClientConfig()` builds system-verifying Quinn client defaults advertising only `h3` ALPN. Custom TLS roots, certificates and ALPN remain explicit native configuration choices. Establish the authenticated QUIC connection first with `protocols::quic`; HTTP/3 constructors require Rustls handshake metadata proving negotiated `h3`, without probing another protocol or falling back.

`http3::openClient(connection, maxFieldBytes, timeout)` returns the native `(clientConnection, requestSender)` pair. The caller must continuously drive `clientConnection.poll_close`, typically in an owned task, while requests run. `openServer` returns the native server connection; callers drive `accept` and request resolution.

Both consume a connection handle, validate a nonzero field-section limit within the protocol integer range and use a cooperative initialization deadline. Invalid inputs fail before HTTP/3 streams are opened. Native constructor errors remain I/O error sources. Re-exported `h3`, `h3_quinn`, `http` and `bytes` retain the maintained protocol APIs.

Use one logical HTTP/3 driver per QUIC connection; avoid competing drivers on cloned transport handles. Driver shutdown/cancellation, later request/body deadlines, body and concurrency limits, status policy, authority-to-authenticated-identity checks and application authorization remain caller responsibilities.

The constructor deadline covers initialization only, not a request. `maxFieldBytes` is the native field-section accounting limit, including protocol-defined per-field overhead; it is not a hard transport/QPACK allocation or process memory limit. Invalid/cancelled initialization drops owned handles; already-sent control frames and native close/drain work cannot be rolled back.

## Asynchronous WebSocket handshakes

Enable `websocketAsync` for `protocols::websocket::asynchronous`. `openClient(request, stream, timeout)` performs one upgrade on a caller-owned connected Tokio `AsyncRead`/`AsyncWrite` stream and returns the native `(WebSocketStream, response)`. `openServer(stream, callback, timeout)` requires an explicit native header callback for Origin/authentication/subprotocol policy; `NoCallback` explicitly chooses no header validation.

Both apply the existing `boundedConfig()` message/frame/write-buffer limits. Native Tokio-Tungstenite APIs and `futures_util` stream/sink utilities are re-exported; no background reader, listener, DNS, dial, retry, redirect or runtime is created.

For secure WebSockets, first authenticate the transport using `protocols::tls::connectTls`/`acceptTls` with the separate `tls` feature, then pass that stream to the upgrade. A `wss` request URI does not itself enable encryption, and these generic stream functions cannot prove that its authority matches the authenticated transport identity.

The caller must enforce that association and its proxy/Origin/subprotocol policy. Handshake callbacks should validate headers, not perform privileged actions; per-message authorization remains separate.

Zero/overflow deadlines fail before stream I/O. A cooperative deadline starts at first poll and rejects late completion; error, timeout or future cancellation drops the owned stream. An underlying shared/cloned transport may have other owners. Synchronous callbacks, crypto or stalled scheduling can return late, and an upgrade response or request headers may already be observable by the peer even when the helper reports timeout.

Subsequent message I/O, cancellation safety, concurrency, total memory, compression extensions and application budgets remain caller responsibilities. Native handshake errors remain available as the I/O error's source; a failed HTTP upgrade is not silently retried.

Privacy: unifinet installs no logger. The pinned upstream Tungstenite implementation emits serialized client request headers and frame/message contents at TRACE, and close reasons/errors at DEBUG. Production hosts carrying credentials or private traffic must keep the `tungstenite` and `tokio_tungstenite` logging targets at INFO or stricter and avoid indiscriminately logging native response/error objects.

This applies to the blocking adapter too; the library does not change process-global logging policy.

### Blocking secure WebSocket

With both `websocket` and `tls`, `protocols::websocket::openSecureClient(request, tcpStream, tlsConfig, timeout)` performs a blocking TLS/WebSocket upgrade on an already connected TCP socket. Supply an `Arc` of `protocols::tls::createTlsConfig()` for the system-verifying default, or an explicit native Rustls configuration with its own crypto provider and deliberate trust policy.

No global crypto provider is installed or implicitly selected. This helper requires a `wss` URI and passes that URI hostname to the TLS connector. Certificate/hostname verification remains the supplied configuration's policy; it cannot repair a deliberately unsafe custom verifier.

The helper accepts empty or exclusively `http/1.1` ALPN configuration and rejects incompatible alternatives before stream I/O. It performs the RFC6455 HTTP/1.1 upgrade, not HTTP/2/3 extended CONNECT. Native TLS and WebSocket APIs remain in use, with the existing message/frame/write-buffer limits.

The returned native connection is TLS-backed; no plaintext downgrade, DNS lookup, dial, redirect, retry, header-authentication policy or application-message authorization is added.

Use a worker and an already blocking TCP socket. A nonzero representable timeout is installed separately on native reads and writes and remains set after success. These settings also affect other native socket clones; there is no restoration of prior timeouts. This is not an overall exchange or handshake deadline: scheduling, synchronous crypto and repeated successful I/O can exceed it.

Use the async API for a cooperative whole-handshake deadline. Failure releases the owned handshake state; native interruptions return `WouldBlock` after dropping partial state, and other native WebSocket errors remain available as the I/O error source. Other socket owners can keep the transport alive. Upstream trace/debug privacy restrictions above still apply.

## Asynchronous TCP and UDP

Enable `transportAsync` for `protocols::asynchronous::connectTcp(address, timeout)` and `bindUdp(address, timeout)`. Both take numeric `SocketAddr` values and return native Tokio sockets. `acceptTcp(&listener, timeout)` accepts one native TCP stream and peer address from a caller-owned listener.

`protocols::asynchronous::net` and `nativeIo` expose the native socket and asynchronous I/O APIs. The caller supplies a Tokio runtime with I/O and time drivers enabled; the library starts no runtime/task.

TCP setup performs one connection attempt, without DNS, TLS, retries or application data. UDP setup binds a local endpoint without selecting a peer or sending any datagram.

Native errors retain their error kind/code. Invalid zero or unrepresentable timeouts fail before native access. The cooperative setup deadline begins on first poll and rejects late completion; native synchronous work/runtime stalls can still delay return. Cancelling releases the owned attempt, but cannot retract already-emitted TCP packets or a connection observed by the peer.

The timeout only covers setup. Returned socket reads/writes/sends/receives have no installed timeout; bound later operations explicitly. Native UDP receive APIs can truncate datagrams when the caller's buffer is too small. Drop the returned socket to release it. Transport connection does not authenticate the peer or establish application health.

Native socket methods and their platform-specific options remain available; no common portability guarantee is added for those options.

`connectUdp(localAddress, peerAddress, timeout)` binds and selects a numeric UDP peer under one cooperative deadline. Setup sends no datagram and does not prove reachability or authentication. Failure/cancellation releases its owned socket; later native send/receive operations need separate deadlines and size bounds.

`acceptTcp` borrows the listener; it does not create a listener, authenticate clients or start service tasks. Invalid deadlines are rejected before accepting. Dropping a pending wait or timing out keeps the listener available. Queued clients remain governed by the listener's native backlog; if an accepted result arrives after the cooperative deadline, its stream is dropped.

No guarantee is made about queue position, pending clients or hard return timing under runtime stalls. Subsequent stream I/O requires its own bounds.

## MQTT clients

Feature `mqtt` exposes `protocols::mqtt::{rumqttc, createMqttClient}` for MQTT 3.1.1. Supply native `MqttOptions`, queue capacity (1..=1024), packet limit (2..=1 MiB) and inflight limit (1..=1024). Construction returns an AsyncClient and caller-driven EventLoop without connecting or spawning tasks.

The feature alone supplies plaintext TCP; choose `mqttTls` and `createMqttTlsClient` with an explicit Rustls client configuration for encrypted transport. The broker host is the TLS server identity. Existing `protocols::tls::createTlsConfig` supplies system verification; custom trust is the caller's responsibility. The TLS constructor forces TLS without plaintext fallback.

Continuously poll the event loop on a caller-owned runtime. Native queue admission is not delivery: QoS0 has no broker acknowledgment; QoS1 requires an Incoming PubAck event. Awaited enqueue and event-loop polling must run independently to avoid blocking on a full queue. The queue bounds request count, not aggregate payload allocation.

Apply application payload bounds before allocating requests. Native options/events may contain credentials, topics and payloads; avoid logging their Debug output.

The caller owns deadlines, reconnect policy and cancellation by stopping/dropping its loop; construction is not a complete managed messaging service. Local fixtures verify CONNECT/CONNACK, QoS0 publish, QoS1 acknowledgment and trusted/untrusted TLS. Additional local fixtures verify QoS0 subscription acknowledgment/message delivery, caller-driven reconnect after a clean-session peer exit, and dropping a connection after a caller deadline while CONNACK is withheld.

These do not prove durable session recovery or rollback of admitted messages. QoS2, broader MQTT5 behavior, persistent-session recovery and Windows/macOS runtime qualification remain pending.

MQTT packet bounds retain native codec semantics: incoming `maxPacketBytes` limits the MQTT remaining length, excluding the fixed header (up to five additional bytes). It is not a hard total-memory cap. Local wire fixtures verify an invalid packet type returns a native deserialization error and a declared65byte remaining length is rejected against a64byte limit before any body arrives. These two cases are not exhaustive parser fuzzing.

MQTT5 uses `createMqtt5Client` and, with `mqttTls`, `createMqtt5TlsClient`, with native `rumqttc::v5::MqttOptions`. Queue/host/client/keepalive/inflight validation is shared with the MQTT3 constructor. `maxIncomingBytes` replaces the native CONNECT maximum-packet-size property; `inflight` replaces receive-maximum and the outgoing inflight upper limit.

Other native properties remain caller-selected. Outgoing packet size follows broker negotiation rather than a constructor-provided outgoing limit. MQTT3 and MQTT5 native event/property types stay distinct. Caller polling, privacy, queue-memory and cancellation responsibilities apply equally.

## SMTP transport

Feature `smtp` exposes `protocols::smtp::{lettre, createSmtpClient}` using pinned Lettre0.11.23, Rustls and platform verification. Pass a host, nonzero port, positive native operation timeout, native `Tls::Wrapper(parameters)` for implicit TLS or `Tls::Required(parameters)` for mandatory STARTTLS, and optional native credentials.

Plaintext and opportunistic modes are rejected even without credentials. TLS parameter domain must exactly match the connection host. `TlsParameters::new_rustls(host.to_owned())` selects normal system verification; caller-built parameters can change trust and even disable checks through native dangerous options, so their security is the caller's responsibility.

Construction sends no mail or connection request. The returned native async transport runs on the caller's Tokio runtime. Use native `AsyncTransport`/envelope/message APIs for explicit submission; this integration does not enable the message-builder feature, pooling, automatic retries or sendmail.

Cargo feature unification can enable additional native Lettre features in a consuming application, including pooling, so audit the final application's feature tree. No background delivery service is supplied.

The timeout applies to native operations, not total transaction duration or hard cancellation. Wrap explicit operations in a caller deadline as needed. A timeout/drop after DATA or final submission may leave delivery uncertain; do not blindly retry and duplicate mail. Bound message/recipient allocation in the application.

Avoid logging credentials, envelopes, contents or native Debug output. This is SMTP submission, not IMAP retrieval, a mail server or delivery-history storage.

Run tests/native/smtp.sh on Linux/macOS or tests/native/smtp.ps1 on Windows for these loopback-only checks. No administrator privileges or real credentials are used. Native DATA encoding appends a CRLF before its terminator.

Windows fixture sources compile here; native Windows/macOS execution and broader retry/delivery cases remain pending.

## Bounded byte-stream framing

Optional feature framing exports protocols::framing::newFramedStream(transport, maxFrameBytes) and framedStream. Wrap an already connected Tokio-compatible async byte stream. The wire format is exactly a four-byte unsigned big-endian payload length followed by that many bytes. Both peers must agree on this format and application schema; no serialization, message type, protocol version, authentication or encryption is implied.

Frame limits range from 1 byte to 1 MiB; empty frames are allowed. readFrame(timeout) validates incoming length before allocating its bounded payload. writeFrame(bytes, timeout) validates the caller's length before writing a header, payload and flush. A flush means local stream acceptance, not peer receipt or application commit.

Native buffering and other concurrent connections remain outside this per-frame bound.

Each operation takes exclusive mutable access: this API supports sequential request/response, not concurrent full-duplex I/O or multiplexed subscriptions. A partial read/write, EOF, malformed length, native error, deadline or cancellation after I/O starts invalidates the wrapper. Its transport value is dropped, and later operations return NotConnected; no raw transport is recoverable through this wrapper.

Supply an exclusively owned transport for native close-on-failure behavior. Borrowed/shared transport values cannot force other holders to close the underlying resource. Invalid caller limits/deadlines fail without starting I/O; constructor failure drops its consumed transport. An unpolled operation does nothing.

Deadlines require the caller's Tokio timers and are cooperative, with late-result rejection. A deadline detected before taking the transport preserves it because I/O has not begun. Native scheduling/runtime stalls can exceed wall time. Do not retry an ambiguous partial send automatically. Debug exposes only limit/availability; returned bytes still require the application's privacy and allocation policy.

Authenticate local peers and authorize actions before exchanging privileged messages; framing supplies neither filesystem permissions nor pipe ACLs.

## Concurrent framed streams

Optional `framingDuplex` adds `protocols::framing::createDuplexFraming(transport, maxFrameBytes)`. It returns the native Tokio Util `Framed` codec using the same four-byte big-endian wire format and initial 1..=1 MiB payload limit. Import the re-exported `Bytes`, `SinkExt` and `StreamExt`; use `.split()` for independent sending and receiving.

No runtime, task, connection or timer starts in the constructor. The caller supplies deadlines and handles errors.

This buffered API has different cancellation behavior from `framedStream`: cancelling a receive retains a partial frame for a later receive; cancelling a send may leave bytes buffered or already delivered. Do not resend automatically. To flush a pending send without an item type ambiguity, use `SinkExt::<Bytes>::flush(&mut stream).await`.

Drop both split halves to release an exclusively owned transport. Native codec/buffer access permits changing the initial limits; backpressure is not an aggregate application-memory bound. Do not log native debug output or buffers containing private messages. Concurrent framing supplies no request identifiers, multiplexing, peer authentication or action authorization.

Run `tests/native/framing.sh` on Linux/macOS or `tests/native/framing.ps1` on Windows for local fixtures. Windows/macOS source checks do not establish native execution.

## IMAP over TLS

Optional `imap` exports `protocols::imap::connectImapTls(address, serverName, config, timeout)` and the native `async_imap` API. This connects to an explicit numeric address, verifies TLS using the supplied Rustls policy, and returns an unauthenticated client. Reuse `protocols::tls::createTlsConfig()` for system verification.

There is no plaintext fallback, target DNS lookup, login, command, retry or background runtime. The positive cooperative deadline covers TCP/TLS setup only.

Read and validate the server greeting before authenticating; the native API supports LOGIN/SASL, mailbox operations and extensions. Apply separate command deadlines and response/workload limits. Native parser buffering can reach 512 MiB per response and application-held responses add further memory; this integration does not provide a small memory cap.

Native trace logging can include credentials and mail content, and native errors/responses may expose private data. Keep those out of logs. Cancelling a command does not undo its remote effect; after interrupted command exchanges, discard the connection instead of assuming the protocol can safely resume.

For graceful closure use native logout/TLS shutdown as appropriate; simply dropping the transport may produce TLS unexpected-EOF at the peer.

The convenience connector supports implicit TLS. STARTTLS negotiation and additional native extensions remain caller-managed and unqualified here; do not authenticate over a plaintext native client. Run `sh tests/native/imap.sh` or `tests/native/imap.ps1` for local TLS fixtures using disposable fixture credentials and certificates. No real email account is contacted.

`getCompiledProtocol(protocolOperation::windowsLocalServer)` reports this Windows-only server constructor separately from Unix `localUserAdmission`. A compiled entry point does not certify runtime access, narrow SID policy or action authorization.

`getCompiledProtocol(protocolOperation::icmpProbe)` reports build availability without creating a socket or sending a packet. Native ICMP permissions, datagram/raw fallback and runtime reachability remain separate from this status.

The `transportAsync` module also exports `bindTcp(address, timeout)` for numeric listener setup. It returns the native Tokio listener, preserves native bind/listen errors and applies the existing positive cooperative setup deadline with late-result rejection. No task or accept loop starts; callers own interface exposure, `acceptTcp` deadlines and peer authorization. Binding may block synchronously beyond the requested wall time.

`protocols::tls::upgradeTls(transport, serverName, config, timeout)` performs a client TLS handshake over an already-connected owned Tokio-compatible byte stream. The existing numeric `connectTls` now shares this handshake implementation while retaining its full TCP-plus-TLS deadline. For STARTTLS, the caller must first negotiate and validate the protocol response, preserve unread bytes by passing the full buffered transport, and authenticate only after TLS succeeds.

This function supplies neither STARTTLS negotiation nor downgrade detection for that preceding exchange. Errors and cancellation drop the transport value without returning a plaintext fallback; external shared handles may remain open. The deadline is cooperative and applies only to the upgrade handshake.

IMAP STARTTLS handoff is not qualified by the current integration. In pinned async-imap 0.12.0, `Client::into_inner()` returns the underlying transport without the parser read-ahead buffer. Do not assume it preserves unread bytes or that `upgradeTls` repairs bytes already discarded by another layer.

The tested convenience connector remains implicit TLS; a future STARTTLS connector needs explicit greeting/upgrade validation, buffer-handoff proof, post-upgrade capability refresh and failure/cancellation fixtures.

`acceptTls(transport, config, timeout)` also accepts any owned Tokio-compatible async byte stream, including a full buffered transport or local socket. TCP callers keep the same API. It starts no listener and shares the existing cooperative handshake deadline; timeout/cancellation drops the transport value.

Configure server certificates, optional client-certificate requirements and ALPN explicitly. TLS peer identity remains distinct from application action authorization.

## SSH with an exact trusted host key

Optional `ssh` exports `protocols::ssh::connectSsh(address, trustedKey, timeout)` and the native `russh` API. Supply a numeric TCP endpoint and a trusted native `PublicKey` obtained through your application's explicit trust policy. The connector checks key material (comments are not identity), rejects host certificates and all server-initiated channel opens, and returns an unauthenticated `sshConnection`.

It performs no login, shell execution, agent/key-file access, known_hosts update, DNS lookup, forwarding request, reconnect or retry. A mismatched key fails setup before authentication.

The caller's Tokio runtime must have I/O and timers enabled. A positive cooperative deadline covers TCP, identification and key exchange. `sshConnection.handle` retains native authentication/channel APIs; keep the connection owner alive while using them and give subsequent actions separate deadlines/output limits.

Default Russh flow-control buffers are not a total application memory bound. Native APIs can issue remote commands and change remote state; the connector does not authorize those actions. Never log credentials, key material, authentication banners, command output or native trace data automatically.

An owned duplicate TCP control handle calls shutdown in both directions when setup is cancelled/fails or the connection is dropped. `connection.close()` requests the same shutdown and returns its native result. This prevents a stalled key-exchange socket from remaining usable merely because Russh spawned its session task.

It does not prove every native task has already been joined. For observed task completion, close and await `&mut connection.handle` with a separate deadline. Dropping channels does not replace dropping/closing their owning connection. Cleanup in Drop is best effort; use explicit close if the result matters.

Initial fixtures cover exact/changed keys, no automatic authentication, fixture-only explicit authentication, rejection of an unsolicited agent channel, and stalled-key-exchange timeout/cancellation. SFTP, host certificates, known_hosts integration, forwarding, server hosting and wider interoperability are separate unfinished work. Native Windows/macOS qualification remains required.

### SFTP on an owned SSH connection

Optional `sftp` exports `protocols::sftp::startSftp(connection, timeout)` and native `russh_sftp`. First use `connectSsh` with a trusted host key and explicitly authenticate through its native handle. `startSftp` consumes that connection, opens a session channel, waits for the server's successful `sftp` subsystem acknowledgement, then initializes SFTP.

One positive cooperative setup deadline covers all three steps. Denial, malformed responses, failure, timeout and cancellation drop the SSH owner and request socket shutdown. Even invalid input consumes the supplied connection. Setup itself performs no file/directory operations.

The result is `sftpConnection { session, ... }`; its native session exposes file/directory operations and extensions. Keep this owner alive while any files or requests are in use. `close()` shuts down the owning SSH socket and invalidates every channel on it; Drop requests the same shutdown, including when native file objects retain session references.

This is not synchronous task joining, guaranteed graceful SFTP closure or rollback of remote writes. Explicitly close native files and finish required writes before closing their owner. A timed-out write may already have changed remote data.

Pinned russh-sftp3.0.1 implements SFTP v3 and native extensions. Its default packet cap is256 KiB, preferred write packet32 KiB, per-file read/write concurrency16, and per-request timeout10 seconds. These are distinct limits: the native outgoing queue is unbounded and collected file/directory results can exceed packet limits.

Bound caller concurrency, retained output and operation deadlines separately; for bounded downloads use native file streaming with an explicit byte limit instead of reading arbitrary remote files wholesale. Native session settings can change limits. Do not automatically log paths, file contents, handles or native trace/error data.

Run `sh tests/native/sftp.sh` or `./tests/native/sftp.ps1` for fixture-only transfers. The server exposes a bounded virtual in-memory file, not a host directory. These checks cover binary transfer, explicit file close, missing-path error, subsystem denial, stalled initialization and owner cleanup on cancellation.

Server hosting, filesystem confinement, rename/extension interoperability, resource pressure and Windows/macOS native qualification remain separate work.

### Mandatory encrypted FTPS setup

Optional `ftps` exports `protocols::ftp::connectFtps(address, serverName, config, timeout)` and native `suppaftp`. Supply a numeric TCP endpoint, explicit TLS identity and trusted Rustls configuration (reuse `createTlsConfig` for system verification). One positive cooperative deadline covers greeting, AUTH TLS, verified TLS handshake, PBSZ0 and PROT Private acknowledgement.

TLS or protection refusal fails setup; no plaintext fallback or credentials are returned/sent. The function sends no login, file command, active-mode listen request or DNS lookup, and starts no retry loop.

The returned native client starts in passive mode with the NAT workaround enabled: PASV data IPs use the control peer while retaining the advertised port. Native advanced methods may override that restriction or change transfer protection/mode. After explicit login select `suppaftp::types::FileType::Binary` through `transfer_type` before binary transfers; native default is ASCII.

Later command/data operations need independent deadlines, byte limits and completion handling. Setup success is not proof of encrypted transfer interoperability, filesystem authorization or rollback on interrupted writes.

Native setup failure/cancellation drops the owned control transport. Cooperative timers/native verification may return late; OS verifier work can continue separately. SuppaFTP's DEBUG logging includes usernames, and TRACE emits command text including PASS passwords.

Keep the `suppaftp` logging target and its child targets at INFO or stricter for real credentials and sensitive paths; disabling only TRACE still exposes usernames. Do not enable its `no-log` feature as a workaround, because that disables unrelated users of the log crate too. Unifinet installs no global logger or filter.

Native errors preserve the dependency error, but some native TLS errors contain formatted text rather than the original Rustls error chain.

Run `sh tests/native/ftps.sh` or `./tests/native/ftps.ps1` for disposable loopback setup fixtures. Transfer/data-channel, command-injection, buffered-upgrade and broader server compatibility checks remain required before claiming those behaviors as verified. This feature supports explicit and legacy implicit FTPS setup; plaintext FTP remains available only through the explicitly re-exported native library.

The FTPS gate now also verifies a1024-byte binary download and upload over separately negotiated TLS data connections. A PASV response advertises127.0.0.2 while the fixture data listener binds127.0.0.1; successful transfers demonstrate the initial control-peer IP restriction on the tested host.

Native `TransferStream::finish()` consumes each226 completion before a subsequent NOOP/QUIT exchange. These are controlled local transfers, not broad server compatibility or proof against every passive-mode/data-certificate failure.

FTPS data-channel hostname rejection is now checked separately from control TLS: a trusted certificate valid for another name fails the data handshake, while the same chain succeeds for its correct name. The server can receive STOR before that handshake fails, so rejection does not prove the remote file was untouched.

Discard/close the native client after such a failed transfer unless protocol resynchronization has been independently established; do not retry a write automatically.

## Implicit FTPS

Implicit FTPS uses `protocols::ftp::connectImplicitFtps(address, serverName, config, timeout)` with the same inputs and return type. TLS verification occurs before the encrypted220 greeting, followed by required PBSZ0/PROT Private acknowledgements; it sends no AUTH command. One setup deadline includes all of these stages.

The numeric port is explicit (commonly990), with no port guessing, protocol auto-detection, fallback or automatic login. Native commands may change the returned client's protections; the caller owns any such overrides. The `ftps` feature enables suppaftp12.2.1's `deprecated` feature solely to expose its maintained legacy implicit constructor.

Prefer explicit FTPS for new deployments. Both modes share the verified-name TLS connector for passive data channels and initially pin passive IPs to the control peer.

## FTPS restart

FTPS restart uses the returned native client's `resume_transfer(offset).await` before `retr_as_stream`. Select binary transfer mode, verify that the remote file is still the same content/version, retain only a verified local prefix, then read a bounded suffix and finish the data stream to consume the final reply.

In suppaftp12.2.1, the offset is queued locally and REST is sent after passive negotiation immediately before the next data command; that command consumes it even on failure. Offset0 clears it. The next transfer can reject REST even though resume_transfer succeeded. No automatic retries, identity checking, file persistence or atomic recovery is supplied.

Do not blindly resume interrupted uploads: the remote write outcome can be uncertain. Explicit and implicit TLS fixtures verify suffix bytes and one-shot offset consumption.

## Transfer recovery guide

See [transfer recovery](../transfers.md) for SFTP absolute-offset reconnect/resume and FTPS restart guidance.
