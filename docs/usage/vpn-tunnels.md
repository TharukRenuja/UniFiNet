# VPNs and tunnels

[Usage index](../usage.md)

## On this page

- [NetworkManager VPN inventory](#networkmanager-vpn-inventory)
- [Owned packet devices](#owned-packet-devices)
- [Common VPN disconnect entry point](#common-vpn-disconnect-entry-point)
- [macOS Personal VPN status](#macos-personal-vpn-status)

## NetworkManager VPN inventory

Enable `vpnInfo` and call `system::vpn::listNetworkManagerVpnConnections(timeout, maxRecords)`. It reads NetworkManager active objects reporting `Vpn=true` or connection `Type=wireguard`, including connection attempts. Each row preserves the native active-object path, connection type, VPN flag, raw connection state, optional plugin VPN state, and IPv4/IPv6 default flags.

Unknown state numbers remain unchanged; WireGuard does not receive a fabricated plugin VPN state.

This provider does not enumerate unmanaged WireGuard, other VPN applications/managers, every tunnel interface, inactive profiles or proof that traffic is encrypted. A zero-row result means no matching objects from this NetworkManager query. Fields are sequential observations; even an unchanged provider owner does not make the snapshot atomic or predict traffic routing.

Credentials, peer keys, connection names/UUIDs, settings, banners and configuration files are not read. The operation makes no connection or settings change.

`maxRecords` accepts 0 through 4096. A matching record beyond that output bound sets `truncated`; zero can therefore return an empty truncated result. Native list decoding is limited to 4096 paths, 64 KiB per property reply and 1 MiB aggregate property framing, checked after native transport allocation.

Oversized/malformed/duplicate/missing evidence and changed provider ownership fail the query rather than returning a misleading empty snapshot. One asynchronous deadline covers connection setup and all property calls.

Use an ordinary worker for the synchronous facade. Other OSes return Unsupported for this provider-specific function; their adapters are separate work.

`cargo run --locked --features vpnInfo --example vpn` performs a read-only query and prints counts only. It does not display local identifiers or require sudo.

## Windows RAS session inventory

With `vpnInfo`, call `system::vpn::listWindowsRasConnections(timeout, maxRecords)` from a worker. It enumerates active RAS rows, then reads their native status. RAS includes dial-up/non-VPN sessions and excludes VPN implementations outside that provider; neither a row nor a connected native state proves traffic coverage or encryption.

Unknown state/substate values and the connection's native error code remain unchanged. A failed status API call is an `io::Error`, distinct from a successful call returning a nonzero connection error.

Records contain native device type, optional nonzero entry/correlation GUIDs, subentry, flags and raw state/error fields. Names, phone-book paths, phone numbers, device names, endpoints and borrowed handles are not exported. Debug redacts string identifiers. Native enumeration/status buffers still receive OS-provided private metadata and are temporary; secure erasure is not promised.

GUIDs are metadata, not authorization or lifetime proof. Enumeration and later status reads are not atomic; a reused native handle can change association. Missing/invalid native handles fail the query rather than producing a fabricated disconnected state. No enumerated connection is dialed, hung up, closed or owned by the caller.

Output accepts0..4096 with explicit `truncated`. Native enumeration is limited to4096 rows and3 resize attempts; malformed counts/byte sizes, null/duplicate handles and non-growing buffers fail. A deadline is checked around blocking native calls; it cannot cancel them. Successful late results are rejected; native API failure codes remain available.

The current adapter uses modern versioned RAS structures, with no downgrade to older structures. Other operating systems return Unsupported for this provider-specific operation.

## macOS service inventory and unified VPN dispatch

With `vpnInfo`, `system::vpn::listMacosConnectionServices(timeout, maxRecords)` reads configured PPP/IPSec services visible in the default SystemConfiguration preferences. It returns service ID/type, reported enabled flag and optional raw connection status. PPP status uses a status-only reference with no callback or scheduling; IPSec status remains None because this adapter does not assume unsupported status coverage.

PPP can also be non-VPN. These are configured services, including inactive ones, unlike the active-session scopes of the Linux/Windows providers. Other applications' Network Extension tunnels and every virtual interface are outside this list.

No service names, configuration dictionaries, connection options, credentials, endpoints or private preference files are read. No preference lock/write/commit/apply or connection start/stop is performed. Service IDs are native metadata, not authorization; Debug redacts them. Fields are sequential, not an atomic snapshot.

Output0..4096 has explicit truncation. Native arrays above4096 entries fail; strings are bounded to256 UTF-16 units per ID,128 per type and512Ki UTF-16 units aggregate. Native allocations precede these checks, so they are not a hard process-memory ceiling. Missing/malformed/duplicate retained evidence and invalid PPP service status fail rather than becoming an empty/disconnected result.

Unknown status numbers remain raw. Framework errors carry `macosServiceQueryError.nativeCode` as SystemConfiguration codes, not POSIX errors. Native calls can exceed the cooperative deadline.

`listVpnInventory(timeout, maxRecords, provider)` offers explicit `vpnInventoryProvider::{networkManager, windowsRas, macosServices}` dispatch. Match the `vpnInventory` response variant and preserve its scope; the function does not claim equal or comprehensive VPN detection. Provider errors remain unchanged. A provider unavailable on this OS returns Unsupported.

## Owned packet devices

Feature `tunnel` exposes `control::tunnels::createPacketDevice(name, layer)` and an owned `packetDevice`. Linux supports exclusive nonpersistent TUN (`packetLayer::ip`) and TAP (`packetLayer::ethernet`); Windows and other platforms currently return Unsupported. Requires native privilege.

Linux creation leaves the interface down; creation does not configure addresses, routes, DNS or encryption. Dropping closes its queue; external privileged changes or retained external resources can alter cleanup. No descriptor/clone is exported.

`tryReceive(maxBytes)` and `trySend(protocol, bytes)` are nonblocking, with 1..=1 MiB packet bounds. WouldBlock is caller-controlled retry/wait; no implicit deadlines or background thread.

Linux packet-information headers stay internal; receive returns EtherType and complete payload, or an error if truncated/unknown flags. A truncation error consumes the packet. Packet Debug excludes bytes. Send success means kernel injection only; partial writes are errors and must not be retried as suffixes.

IPv4/IPv6 EtherTypes only for IP devices; payload validation is delegated to the kernel. These APIs do not implement VPN encryption. Native runtime proof remains pending; tests/native/tunnels.sh runs a prepared isolated lifecycle gate, requiring /dev/net/tun.

macOS `tunnel` now implements privileged raw utun for `packetLayer::ip`, with explicit canonical `utunN` names. TAP remains Unsupported. It validates the created native name, uses nonblocking recvmsg truncation detection and translates network-order Darwin families into EtherTypes. Closing starts native cleanup, which can be asynchronous.

No NetworkExtension entitlement or ordinary-user permission bypass is provided. Darwin socket creation and fcntl CLOEXEC are separate calls: applications must synchronize concurrent fork/exec with creation. SO_NOSIGPIPE prevents packet sends from terminating the host process. Native SDK/runtime validation remains pending; tests/native/utun.sh requires explicit privileged opt-in and an unused name. Do not run on a production-sensitive machine.

On Windows, the explicit unsafe `createWintunPacketDevice(dllPath, name, ringCapacity)` entry point loads a caller-trusted absolute Wintun DLL with restricted dependency search (DLL directory and System32), creates its adapter and starts a session. The DLL/ABI and dependencies must be trusted and protected against replacement; no signature verification is performed by this crate.

Capacity must be a power of two from 128 KiB to 64 MiB. Native creation can install/update the driver and rename a conflicting adapter; cleanup removes the created adapter but cannot promise successful removal or undo driver installation/renames. No global driver deletion, elevation, download or logger is requested by this crate.

Use a fresh unique name in a disposable Windows test environment. Ordinary `createPacketDevice` stays Unsupported on Windows so its exclusive-name promise is preserved.

Windows I/O uses the same `packetDevice` methods, with native maximum 65535 bytes. Receive copies the packet and releases its ring storage on every success/error path; oversized packets are consumed with an error. Empty ring and full send ring map to WouldBlock, retaining the native error as its source.

Send validates the IP-version/EtherType match; it does not perform full IP checksum/length validation. Successful send means queued submission, not network delivery. Session ends before adapter closes, and DLL stays loaded until both finish. Tests/native/wintun.ps1 requires explicit trusted DLL and driver-change opt-in. Native execution is pending.

Wintun DLL loading itself can initiate native legacy-device cleanup. Its creation effects can remain even if a later session start fails. Treat the entire explicit Windows call as a system-changing operation.

`packetDevice::waitReadable(timeout)` adds a blocking worker-thread wait before `tryReceive`. It uses poll on Linux/macOS and Wintun's borrowed session read event on Windows; it never closes that event or consumes a packet. Returns true for a readiness hint, false for timeout, or an error for native failure/hangup.

Always handle WouldBlock after a hint. Positive timeouts round up to milliseconds and must be at most i32::MAX milliseconds. Interrupted Unix waits retain the original deadline. Scheduling and system sleep can extend wall time; this is not hard cancellation, an async runtime adapter or a GUI message-pumping wait.

## Explicit NetworkManager VPN disconnect

Optional `vpnControl` adds `control::vpn::deactivateNetworkManagerVpn(timeout, &networkManagerVpnTarget)`. Build the target from the exact `nativeOwner` and active-object path in a current NetworkManager VPN inventory, then obtain host/user authorization before calling. Capability discovery exposes `controlOperation::vpnDeactivation`; NetworkManager deactivation is Linux-only.

Windows has the separate pending RAS operation below; macOS offers the configured PPP stop below; NetworkExtension control is separate. No automatic provider fallback occurs.

The operation reuses the bounded VPN inventory reader, requires the same unique service owner and an exact currently listed VPN or managed WireGuard object, then submits DeactivateConnection to that pinned owner. Non-VPN/missing targets, incomplete evidence, provider change and invalid input fail before submission.

The native provider still enforces its grants. It reads no settings/secrets, deletes no profile, creates no connection and never elevates/retries. Generic saved-profile activation/deactivation remains in the existing Wi-Fi control API; this is a VPN target guard rather than a duplicate transport.

Disconnecting can remove routes/DNS/interface state and interrupt traffic. Receipt means native acknowledgement, not finished teardown, restored routing, persistent autoconnect disablement or leak protection. NetworkManager policy may later reconnect. Manager changes can race the inventory check; an object path/owner is not exclusive ownership.

`networkChangeError` retains submission/acknowledgement phase, including timeout after submission. Timing out does not retract native work. Poll fresh inventory/state for completion; never infer disconnected from a missing/error response. Target Debug redacts identifiers.

## Windows RAS VPN teardown

With `vpnControl`, `beginWindowsRasVpnDisconnect(timeout, &windowsRasVpnTarget)` selects one whole RAS VPN connection by its nonzero entry GUID and correlation GUID from current inventory. The wrapper requires two complete bounded enumerations with the same matching VPN handle, checks native status before submission, and refuses missing, non-VPN or ambiguous targets.

Identifiers are metadata, not authorization or retained lifetimes; native grants and serialized host writers are required, and handle reuse can still race the checks. This stops the whole connection, potentially all multilink links, rather than one subentry. It never dials, reads credentials, calls CloseHandle, elevates or automatically retries.

Success returns a must-use `windowsRasDisconnect`: native hangup was acknowledged but teardown may still be pending. Keep the process alive and call `isComplete(timeout)` until completion before exit or connection reuse. Only the documented native invalid-handle status proves completion; other native errors retain uncertainty.

Once completion is known, later checks avoid querying a potentially reused handle. Dropping the object does not wait or reissue hangup. The host must supervise unresolved cleanup and preserve a local recovery path.

If a successful hangup call returns after the begin deadline, the wrapper deliberately returns the pending object with `acknowledgementLate() == true`, keeping cleanup reachable. This is not timely success. Native failure retains attempted/acknowledged error phase/code; do not infer rollback.

Status polling has a cooperative deadline and preserves native errors even if the call returns late. There is no hard cancellation of synchronous RAS calls or routing/leak-protection guarantee. The operation is Unsupported outside Windows. Target Debug redacts both GUIDs. Native Windows execution remains pending.

## Common VPN disconnect entry point

`control::vpn::beginVpnDisconnect(timeout, &vpnDisconnectTarget)` dispatches an explicit `networkManager(...)`, `windowsRas(...)` or `macosPpp(...)` target to the same validated native functions above, preserving their error types and submission phase. There is no provider guessing or fallback.

It returns `vpnDisconnectOutcome::networkManagerAcknowledged`, `windowsRasPending(pending)` or `macosPppAccepted(status)`; handle each according to its native lifecycle. None is a portable disconnected flag. The outcome is must-use to warn on accidental disposal of a returned RAS cleanup object.

Both target variants remain available in portable code, with redacted Debug. Unsupported providers return Unsupported; malformed targets/deadlines fail validation. macOS PPP control does not cover NetworkExtension/IPSec or prove that a PPP service is a VPN. The ordinary `vpn` validation group never disconnects a real connection.

## macOS configured PPP stop

`beginMacosPppStop(timeout, &macosPppTarget)` takes an explicit service ID and `forceDisconnect` choice. The adapter opens read-only SystemConfiguration preferences, requires the exact configured service ID and native PPP interface type, and retains a type-checked connection reference with no callback/run-loop registration.

It reads no user options/secrets, changes no preferences, starts no connection and never elevates or retries. Non-PPP services are refused; PPP can be dial-up or another connection type rather than VPN.

Stop acceptance is asynchronous and arbitrated: `forceDisconnect=false` can leave a connection running for other interested apps. True explicitly overrides their interest and requires host/user authorization. No automatic escalation from false to true occurs. The common dispatch returns `macosPppAccepted(status)`; inspect `status.nativeStatus(timeout)` for current native state.

Zero means currently disconnected, not permanent disconnection or proof of this request's effect. Unknown states remain raw; invalid service is an error. Native SCError codes remain distinct from errno through typed errors.

Late acceptance returns the retained object with `acknowledgementLate()==true`, so status inspection remains available. Drop releases its reference without another stop, force or rollback. Deadlines are cooperative, service IDs are not retained configuration lifetimes, and concurrent configuration writers must be coordinated.

This does not control NetworkExtension/IPSec, supply leak protection or restore routes/DNS. Native SDK/real-provider execution remains pending.

## macOS Personal VPN status

`macosVpn` enables `control::vpn::requestMacosPersonalVpnStatus`. Call on the main thread of a properly signed/entitled macOS host with an active main run loop. The callback receives `configured`, `enabled`, `onDemandEnabled` and raw `nativeStatus` after loading preferences, or a retained native load error.

Inspect errors explicitly; Debug omits native userInfo. No labels, server addresses, protocol settings or secrets are returned.

This is the calling app's Personal VPN manager, separate from configured PPP control, custom tunnel managers and all-system VPN inventory. It performs no save/remove/enable/start/stop or elevation. The wrapper admits one pending load; direct singleton access must be serialized by the host too.

Early errors do not call completion. There is no hard timeout or cancellation: keep the run loop alive, and supervise an unacknowledged request rather than retrying. A missing callback keeps admission blocked even if native callback storage is released. Callback panics are contained but panic hooks can log.

Flags and status are not an atomic snapshot or proof of working routes, encryption or reachability. Native host qualification remains pending.

`requestMacosPersonalVpnChange(macosPersonalVpnAction::start | stop, completion)` explicitly controls the same app-owned existing configuration after loading preferences. Missing configuration rejects before any connection request. Start uses saved configuration without credential options and preserves native NSError; stop returns no native error acknowledgement.

The callback's status is observed after submission, not completed connection/teardown. Serialization ends after load/submission, not at a terminal VPN state. Native on-demand policy may reconnect after stop. No profile creation, settings writes, elevation, fallback, retry or rollback. A host timeout or callbackFailure cannot retract control or prove nothing was applied; inspect later native status before deciding further action.

Requests can change routing and interrupt traffic. Keep these operations behind the host's explicit user authorization; ordinary tests never submit them.
