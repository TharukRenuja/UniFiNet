# Wi-Fi

[Usage index](../usage.md)

## On this page

- [Radio and cache](#passive-networkmanager-radio-state)
- [Current links](#shared-current-wi-fi-links)
- [Scans](#explicit-networkmanager-scan-request)
- [Connect](#networkmanager-saved-profile-activation)
- [Observe changes](#bounded-networkmanager-connection-observation)

## Passive NetworkManager radio state

Enable `wifiInfo` and call `system::wifi::readNetworkManagerRadioState(timeout)` from an ordinary-user worker. Linux reads existing NetworkManager global software/hardware radio switches, without scans, settings or credential reads. The two booleans are independent sequential observations, not per-adapter connection status or Internet health.

Native manager/permission errors remain errors; other operating systems return Unsupported. Deadlines are cooperative and do not forcibly interrupt native connection work.

`system::wifi::readWifiRadioState(timeout)` selects the native radio reader: Linux returns NetworkManager global switches; Windows returns interface GUIDs, raw interface state and per-PHY software/hardware states. Match the provider variant because these scopes differ. Unknown Windows PHY values stay explicit, GUIDs are redacted from Debug, and native errors fail the snapshot.

This operation does not read SSIDs, profiles or credentials, scan, request location, or change settings. macOS returns client-vended BSD interface names and `on`/`offOrError` power reports. A false CoreWLAN reply cannot establish that a radio is off.

Windows caps copies at 1024 interfaces and 64 PHYs each, after native allocation; no snapshot atomicity or hard cancellation is promised. macOS caps copied interfaces at 1024 and names at 255 UTF-16 units after native allocation. Windows/macOS runtime validation remains pending.

### Passive Linux Wi-Fi devices

`system::wifi::listNetworkManagerWifiDevices(timeout, maxRecords)` reads selected metadata from an existing NetworkManager service. It returns ordinary Wi-Fi devices with a raw state/mode/capability mask, managed flag, native link bitrate in Kb/s and last OS scan time. It never requests a scan or reads AP/SSID/MAC/profile/credential properties.

NetworkManager 1.12 or newer is required for the scan-time property; native query failures remain errors.

`nativeInterfaceName` preserves NetworkManager's escaped control-interface name. It may differ from a data-interface name and must not be passed directly to OS APIs as an unescaped name. `lastScanBootMs` is CLOCK_BOOTTIME milliseconds; -1 means never scanned and a nonnegative value does not prove current cache freshness.

Link bitrate is not measured throughput. `nativeOwner` and object paths identify observations within the current bus lifetime, not durable hardware identity. The snapshot is sequential, so fields can change between reads.

Use an ordinary-user worker and a 1..=1024 record limit. `truncated` reports another Wi-Fi record beyond that output limit. The reader caps initial replies at 1 MiB/4096 paths, properties at 4096 bytes, total replies at 16 MiB, paths at 1024 bytes and escaped names at 255 bytes. These checks occur after the D-Bus library receives native messages; they are not a hard memory or cancellation guarantee.

Other OSes return Unsupported for this explicit NetworkManager provider; iwd, wpa_supplicant and P2P devices are not covered.

### Cached Linux Wi-Fi networks

Call `system::wifi::listNetworkManagerAccessPoints(timeout, maxRecords)` with `wifiInfo` enabled to explicitly read existing ordinary Wi-Fi device caches. It uses NetworkManager's `GetAllAccessPoints`, including entries whose names are unknown. It does not request scans, change radios, associate, or read saved profiles/passwords. Windows and macOS return Unsupported for this explicit provider.

Records retain their native device/object paths, raw SSID bytes (0..=32, including NUL/non-UTF-8), optional six-byte BSSID, frequency in MHz, signal quality in percent, advertised maximum bitrate in Kb/s, optional announced bandwidth in MHz, raw mode/security flags and last-seen CLOCK_BOOTTIME seconds (-1 means never seen in scan results).

Empty native BSSID becomes None; an all-zero address stays explicit. Missing bandwidth becomes None only for the exact native UnknownProperty error; denial and malformed values remain failures. These cached, sequential observations do not establish current presence, connection, trusted identity or safe security. Unknown flags and zero values are retained.

Snapshot Debug prints counts only. Per-record Debug hides SSID/BSSID and object/device paths but still exposes radio metadata. Raw fields remain sensitive data in memory, and callers control display and storage; redaction provides neither encryption nor zeroization. Treat SSID as bytes and escape it when rendering rather than interpreting it as markup or a C string.

Use an ordinary-user worker, a cooperative timeout and 1..=1024 output records. The existing owner, path, property and aggregate reply bounds apply; these are post-receipt bounds, not a hard native memory or cancellation limit. Truncation does not fetch identities beyond the output limit. Provider failures retain only a `networkManagerQueryError` with optional native error name/OS code; private provider messages and raw error replies are dropped.

Local invalid arguments and expired deadlines remain local errors. No automatic logging or persistence is added.

### Unified cached Wi-Fi query

`system::wifi::listCachedWifiNetworks(timeout, maxRecords)` selects the native cache provider with `wifiInfo`: NetworkManager on Linux, Native Wi-Fi on Windows. macOS uses CoreWLAN. Match `wifiNetworkSnapshot` for provider-specific metadata and time/security semantics. This operation is an explicit sensitive read, not a requested scan or connection.

Windows can show its location-consent prompt and return access denied. Call from an ordinary-user worker after a relevant user action; the library does not elevate, impersonate, change consent/settings or retry through a privileged account. Native errors, including radio-off/service-unavailable errors, fail the snapshot. The native call is synchronous with a cooperative deadline.

Windows records retain raw SSID bytes, BSSID, interface GUID, driver signal metrics, PHY/type codes, timestamps, capability bits and opaque information-element bytes. Snapshot Debug is count-only; record Debug hides identities and IE contents. These fields remain sensitive raw data; neither redaction nor this library encrypts or erases them.

Do not treat cached radio data as authenticated identity, current presence, or a security verdict. Validate IE contents before interpreting them.

The Windows copy is capped at 1024 total records across at most 1024 interfaces, with 4096 native BSS rows per table, 16 MiB per BSS table/cumulative BSS replies, 32 SSID bytes and 2324 IE bytes per copied record. Native allocation precedes these checks. Truncation limits copied records, while Windows still returns a full native table.

Unknown native type/flag values remain raw. The reported rate-set length is retained but its array is not copied/interpreted pending Windows runtime calibration. Native Windows execution and permission/lifecycle behavior remain unverified.

### macOS cached Wi-Fi observations

`listCachedWifiNetworks` selects CoreWLAN on macOS; `system::wifi::listMacosWifiCache` is also available explicitly. Both read client-vended interface caches without scans, profiles, keychain, association, radio changes or an explicit permission-request API.

Use an ordinary-user worker following a relevant user action. The host app owns location consent, signing/sandbox and usage-description setup. Real Mac behavior remains unverified.

A nil cache is an error; an empty set is an empty native cache, without proving nearby-network absence or authorization. SSID bytes and BSSID are optional: unavailable fields do not establish the reason. Some(empty SSID) stays distinct from None. Driver signal/noise, raw channel number/band/width, beacon interval and IBSS response retain their native meaning.

No percentage, observation timestamp or security verdict is invented. Native set order is unspecified.

Raw IE data can carry identifiers. The reader deliberately withholds it when SSID is absent/empty or BSSID is absent/all-zero; `informationElementsWithheld` explains that reader decision without claiming denial. Native nil IE data is also None with the flag false. This conservative guard is not independent location-authorization proof and can withhold IEs for an authorized hidden network.

No native objects escape the query; returned Rust data remains sensitive. Snapshot Debug is count-only, and record Debug hides identities/IEs while retaining signal metadata.

Limits after native allocation: 1024 interfaces, 4096 native cache objects per interface, 1024 copied records, 255 UTF-16 units per interface name, 32 SSID bytes, 64 KiB per IE blob and 16 MiB total copied NSData bytes.

Errors fail the query; no hard native-allocation or cancellation bound is promised. Unknown channel enum values and raw zero values remain explicit.

### Optional macOS location-status evidence

Enable `wifiAccess` for `system::wifi::readMacosWifiLocationAccess(timeout)`. This optional feature includes `wifiInfo` and adds the maintained Core Location binding on macOS. The result keeps the global `servicesEnabled` switch separate from native app authorization: notDetermined, restricted, denied, authorizedAlways, authorizedWhenInUse or unknown(rawCode). Other OSes return Unsupported for this explicit provider.

This is a sequential current-process snapshot, not a Wi-Fi permission verdict, authorization token, precise-accuracy check or foreground/background eligibility test. It does not inspect another GUI process or automatically relax the cached-IE guard. No coordinates, Wi-Fi cache, manager/delegate, tracking subscription or permission-request selector is used. The packaged app's identity, lifecycle and native policy still matter.

Use an ordinary-user worker: class queries can block, and the deadline only rejects late results. The compatibility class status getter is deprecated in favor of instance/delegate status; it is used here to avoid constructing a run-loop-bound manager for a one-shot library query and to support older deployment targets.

A live GUI should use its own native manager delegate for changes rather than poll this API. Native runtime and SDK-gate verification remain pending.

### Current NetworkManager Wi-Fi links

With `wifiInfo`, `system::wifi::listNetworkManagerWifiLinks(timeout, maxRecords)` reads ordinary Wi-Fi devices from the existing pinned service owner. Each record retains the native device state, wireless mode, current bitrate in Kb/s, escaped control-interface name and optional active AP object path.

The native root path becomes None; it does not establish radio-off, Internet failure or a particular connection mode. Unknown native states/modes remain raw, and bitrate is not measured throughput.

This query does not enumerate cached APs, read SSID/BSSID or saved profiles/secrets, scan, associate or change settings. AP references can be correlated with a separately requested cache snapshot only within the same bus owner/lifetime; this is not an atomic join or authenticated/durable identity.

Fields are sequential and can change during roaming. No connected/Internet-safe boolean is inferred. Other OSes return Unsupported for this explicit NetworkManager provider.

Use an ordinary-user worker with a cooperative timeout and 1..=1024 records. Existing post-receipt bounds apply: 4096 device paths, 1 MiB path reply, 4096-byte property reply, 16 MiB total replies, 1024 bytes per path and 255 bytes per escaped interface name. Truncation avoids querying extra link properties.

Debug hides interface and AP/device paths; errors retain native names/codes through networkManagerQueryError without private native messages. Raw returned references remain sensitive in memory. No persistence is added.

### Current Windows Wi-Fi links

With `wifiInfo`, `system::wifi::listWindowsWifiLinks(timeout, maxRecords)` explicitly queries each selected interface using Native Wi-Fi current_connection.

Windows may prompt for location and can return access denied. Use an ordinary-user worker after a relevant user action; the library does not elevate, impersonate, bypass consent, retry through a service, scan or change settings.

Each interface keeps the earlier enumeration state separately from the later connection's native state/mode. None means only ERROR_INVALID_STATE from that query; denial/service/other failures fail the snapshot. Returned attributes retain raw SSID bytes, BSSID, PHY/BSS codes and index, signal quality percent, native rate reports and native security/802.1X/auth/cipher values.

Unknown codes and noncanonical BOOL values are preserved. No Internet reachability, trusted identity or security verdict is inferred. Rates stay raw pending native unit calibration; they are not measured application throughput.

The OS allocation includes profile-name storage; this library does not decode or copy that field into its returned model, but cannot prevent it existing temporarily in native memory. No profile/credential lookup is performed. Debug hides SSID/BSSID/interface identity; raw public fields remain sensitive. No encryption, zeroization, logging or persistence is added.

Limits are 1..=1024 output interfaces, 1024 enumerated interfaces, 1 MiB per connection reply and 16 MiB cumulative successful connection replies, checked after OS allocation. Truncation avoids connection queries beyond the output limit. Native successful allocations and sessions use RAII cleanup; failure output pointers are not treated as owned buffers.

Calls are sequential, synchronously blocking and cooperatively deadline-bounded. Other OSes return Unsupported for this explicit provider. Windows runtime, consent and driver/lifecycle gates remain pending.

### Shared current Wi-Fi links

`system::wifi::listWifiLinks(timeout, maxRecords)` under `wifiInfo` selects NetworkManager on Linux, Native Wi-Fi on Windows or CoreWLAN on macOS. Match the `wifiLinkSnapshot` provider variant. This is an explicit sensitive current-link read, separate from cached nearby networks and routine radio state.

It can trigger Windows location consent. Call from an ordinary-user worker after a relevant user action; denial remains a failure. No scans, settings changes, profiles, secrets or elevation are performed.

CoreWLAN links preserve optional raw SSID/BSSID/channel, native mode/PHY/security, power, reported service-active, RSSI/noise dBm and transmit-rate Mbps. Nil identities can mean native error, nonparticipation or unavailable access. Zero signal/rate and false service-active also have ambiguous native error meanings; `offOrError` remains explicit.

No connected or permission verdict is synthesized. Empty SSID stays distinct from nil, raw unknown enum values remain explicit and nonfinite/negative transmit-rate reports fail. No throughput conversion or security rating is invented.

The Mac reader uses shared-client-vended interfaces in an autorelease pool; no native objects escape. It reads no cache, information elements, keychain, profiles, credentials or location coordinates, and invokes no consent-request selector. The host app owns consent/signing/lifecycle. Limits after native allocation: 1024 interfaces/outputs, 255 UTF-16 name units, 32 SSID bytes, 17 BSSID units and 16 MiB total NSData copies.

Output limit is 1..=1024; truncation skips sensitive properties beyond it. Calls are sequential and cooperatively deadline-bounded. Debug hides interface/SSID/BSSID identity, while raw fields remain sensitive.

The three providers have different fields, scopes and units. A Linux AP path can reference a separate cache record under the same owner; Windows returns current association attributes; Mac may return unavailable identities without explaining why. Neither sequential native queries nor separate snapshots establish an atomic connection, Internet access or authenticated radio identity. Native Windows and Mac lifecycle/consent/driver execution is still pending.

### Explicit NetworkManager scan request

Enable the separate `wifiScan` feature and call `system::wifi::requestNetworkManagerWifiScan(timeout, nativeOwner, nativeDevicePath)` only after an explicit user action. Obtain the unique owner and ordinary Wi-Fi device path from a recent NetworkManager snapshot. This active operation can cause RF scanning/probes under OS policy; `wifiInfo` status/cache/link reads never call it.

The library sends an empty options dictionary, with no directed SSID list, automatic retry, profile/credential lookup, radio enabling, settings change, elevation or consent bypass. Native authorization, busy and service errors remain failures.

**Success is only a `networkManagerScanReceipt` acknowledging the request.** `previousLastScanBootMs` is the earlier CLOCK_BOOTTIME timestamp (-1 means never), not a completed scan or fresh cache. A later LastScan change can be caused by another scan and is not a per-request completion token. The separate wifiScanAsync observer below can await later native scan evidence. No automatic cache read follows this call.

The expected unique service owner must match the current pinned owner before submission; replacement is not silently accepted. The target must be a bounded non-root D-Bus object path and an ordinary Wi-Fi device. Selected properties/reply keep the existing 4096-byte per-property/method and 16 MiB aggregate post-receipt bounds.

Owner names are capped at 255 bytes and device paths at 1024. Native LastScan support is required.

Inspect `networkManagerScanError` inside the returned I/O error. `submissionAttempted` is false for backend failures before dispatch, true once a call was attempted. True does not prove the daemon received or applied it; a timeout/lost reply after dispatch also cannot establish cancellation.

Do not blindly retry. Invalid timeout and non-Linux Unsupported return before dispatch. Native error names/codes remain in the sanitized cause without raw replies/private messages. Debug hides target paths; raw receipt references remain sensitive.

Use an ordinary-user worker. Native calls are synchronous/cooperative and cannot retract submitted operations. Native RF completion, hardware scheduling and permissions are not verified by synthetic acknowledgment tests. A deliberately ignored native test exists for an explicitly chosen real scan; it has not been run here.

### Await native scan-finished evidence

Enable `wifiScanAsync` for `system::wifi::requestNetworkManagerWifiScanAndWait(timeout, nativeOwner, nativeDevicePath)`. It uses the caller's Tokio runtime with time enabled and creates no runtime. This is an explicit active request followed by observation: subscribe to the selected device's PropertiesChanged and service-owner changes, read a baseline, submit once, require acknowledgment, then observe a strictly later LastScan timestamp.

Earlier/equal queued timestamps are ignored. The timestamp is native evidence that a scan finished after the baseline; another client's/background scan can cause it. It is not a per-request causal completion token, fresh-cache guarantee or permission verdict.

Success contains the acknowledgment receipt and observed CLOCK_BOOTTIME timestamp. Errors contain `networkManagerScanWaitError`: `submissionAttempted` becomes true before dispatch and `receipt` becomes Some only after valid acknowledgment. A missing receipt cannot prove the request was not received.

A deadline or dropped future cannot retract radio work. No automatic retries, reconnection, cache/profile/secret reads or consent bypass occur.

Command and signal traffic use separate owned D-Bus connections with matching bus IDs checked before submission, so bounded signal queues cannot block acknowledgment. The expected owner is checked after subscribing and before success; loss/replacement fails without switching services. Owner/path references belong to one bus lifetime; do not persist and reuse targets across bus restart.

One deadline covers setup, acknowledgment and observation. Post-native limits: selected RPC replies 4096 bytes, property signals 16384 bytes, aggregate inspected messages 16 MiB, 4096 processed signals and 64 changed/invalidated properties per signal. Queue capacities are checked at no more than 32 property and 8 owner messages.

Framework setup messages/native allocations precede these checks; no hard native-memory or gap-free delivery guarantee is made. Invalidated LastScan is reread; conflicting updates/invalidation, malformed values, lost streams and oversized messages fail visibly. Dependency drop queues match removal; private-bus cancellation checks verify subscriber connections disappear, without proving hardware cancellation.

Debug and returned errors redact target/provider messages, while raw receipt references remain sensitive. Dependency tracing is separate: native match-rule spans can contain paths, so hosts must filter/redact dependency logs. Real RF completion, permissions, scheduling and service lifecycle remain native gates. Windows/macOS return Unsupported for this explicit provider.

### Windows and shared scan submission

With `wifiScan`, `system::wifi::requestWindowsWifiScan(timeout, nativeInterfaceGuid)` explicitly asks Native Wi-Fi for a scan. Use a canonical 36-character interface GUID from a current radio/link snapshot. Hex letters may be either case; braces, nonhex characters, altered hyphen positions and extra bytes are rejected.

The target must still appear in the bounded native interface enumeration before submission. This is a live reference, not retained hardware identity or an authorization credential.

One `WlanScan` is called with null directed-SSID, IE and reserved parameters. Driver/OS policy can send probes; this is not a guaranteed passive RF operation and can temporarily affect latency.

Windows may show location consent or deny access. Run an ordinary-user worker after a relevant action; no retry, impersonation, elevation, radio/settings change or saved profile/credential read is performed.

Success is only `windowsScanReceipt`, not scan completion or cache freshness. Errors retain `submissionAttempted` and optional native OS code in `windowsScanError`. A call attempted with a lost/late reply may have affected the radio; never treat timeout as cancellation or retry blindly. Native status is preserved even when its reply is late and the I/O kind becomes TimedOut.

The cooperative deadline is checked after native session cleanup too; it cannot interrupt synchronous calls. No completion callback or hidden worker/runtime is created. The existing 1024-interface bound applies after native allocation. Debug hides the target; raw receipt fields remain sensitive.

Native consent/driver/lifecycle and actual scan behavior are unverified here.

`system::wifi::requestWifiScan(timeout, &target)` provides shared submission for NetworkManager, Native Wi-Fi and CoreWLAN targets. It delegates once without fallback, automatic cache read or extra completion wait. Match `wifiScanReceipt`: NM/Windows acknowledge submission; CoreWLAN blocks until the native scan returns and retains only its count.

A target for another OS returns Unsupported. Target/receipt Debug redacts identity. Windows notification observation and the Linux async observer are separate APIs below.

### Active CoreWLAN scans

With `wifiScan`, use `wifiScanTarget::coreWlan { interfaceName }` with the shared request function, or explicitly call `system::wifi::requestMacosWifiScan(timeout, interfaceName)`. It validates and matches a current client-vended interface, invokes one native scan with no directed SSID and `includeHidden=false`, then returns `macosScanReceipt` with interface name and native result count.

Unlike NM/Windows acknowledgment, CoreWLAN's method blocks for the scan and returns a network set. This count-only path does not copy SSID/BSSID/IE properties into Rust, but the native collection exists temporarily. An empty result is not proof of nearby-network absence or permission. Hidden filtering is native policy, not a guarantee about every RF probe.

To explicitly receive network observations, choose `system::wifi::scanMacosWifiNetworks(timeout, interfaceName, maxRecords)` instead. It performs one scan and copies that returned set, not a later cache query. Calling it after the receipt-only function performs a second scan; choose one operation.

Native set order is unspecified. The existing optional raw identity model, nil/zero ambiguities and conservative IE-withholding flag apply; no authenticated identity, security rating or universal freshness claim is added. Debug prints counts and redacts target identity, while raw public data remains sensitive.

Limits after native allocation: 1024 enumerated interfaces, 255 UTF-16 units per target/interface name, 4096 native returned networks, 1..=1024 copied records, 32 SSID bytes, 64 KiB per IE and 16 MiB total NSData copies. Truncation limits copied records, not RF work/native allocation. No native objects escape the public result; autorelease-pool cleanup precedes the final cooperative deadline check.

The deadline cannot interrupt the blocking scan and does not prove RF cancellation.

Use an ordinary-user worker after a relevant action. The host owns signing, sandbox, location consent and lifecycle; service/helper permission is not GUI permission. No radio/settings/profile/keychain/credential/coordinate calls, retry, elevation or consent bypass are added. `macosScanError` retains attempted state, native code and a domain category (coreWlan/posix/osStatus/cocoa/other).

Arbitrary domain text, NSError objects, localized descriptions and user-info dictionaries are not copied into the error. Late native errors keep category/code while the I/O kind becomes TimedOut. Local errors without NSError have no native category/code. Native framework exceptions/contract violations are not converted into safe status guarantees.

Windows/Linux return Unsupported for the explicit Mac APIs. Mac SDK, RF/consent/driver/cleanup execution remains unverified here; source type-checking is not hardware proof.

### Windows scan notification observation

With `wifiScan`, `system::wifi::requestWindowsWifiScanAndWait(timeout, nativeInterfaceGuid)` registers ACM notifications before one scan request, requires native acknowledgment, then waits for the first selected-interface scan-complete, scan-fail or removal notice. Success is `windowsScanObservation` containing the acknowledgment receipt.

Windows notices have no per-request ID: background/other-client scans may cause them. This is sampled native evidence, not causal completion of this exact request, fresh cache contents, atomic device liveness or a gap-free event stream. No cache is read automatically.

Use an ordinary-user worker after a relevant action. This function blocks and creates no runtime or worker; Windows may prompt for location or deny access. Never invoke it from a native notification callback or DllMain. One cooperative deadline covers setup, acknowledgment, observation and teardown.

Native calls/teardown cannot be forcibly interrupted, and timeout does not establish RF cancellation. No retry, reconnect, profile/secret/IE read, radio change or elevation occurs.

The callback filters ACM source and interface GUID, copies only scalar notices and the four-byte WLAN scan-failure reason, and uses an eight-entry bounded channel with nonwaiting send. It retains no native notification/payload pointer and performs no native API calls or logging. Other notification payloads, including profile/SSID information, are ignored.

Malformed relevant payloads and observed channel overflow fail visibly. The OS must honor its readable native header/payload contract; this is not isolation from a defective native provider.

`windowsScanWaitError` retains attempted state, optional acknowledged receipt, Win32 operation code, distinct WLAN scan-failure reason, notification-loss flag and native close error. The receipt is Some only after valid acknowledgment; absence cannot prove the request was not received. Late results become TimedOut while retaining available native codes and acknowledgment state.

Debug hides target identity; no reason-to-description string lookup is performed.

Callback allocation stays stable until successful native unregister or handle close establishes quiescence. Both operations run on the worker without callback-held application locks. Successful close also removes registration.

If close fails, `cleanupNativeError` is visible. If unregister and close both fail after registration was attempted, `callbackStateRetained` is true: allocation is intentionally retained until process exit to avoid callbacks into freed memory; native handle cleanup may also remain incomplete.

Do not blindly retry such failures. Drop provides the same cleanup fallback during unwinding, when no error can be returned.

Actual Windows RF/consent, callback races and teardown behavior remain unverified here. An ignored teardown-only native test can exercise registration/close without requesting a scan; a separate RF gate observes completion. Non-Windows providers return Unsupported for this explicit API.

### Shared asynchronous scan observation

Enable `wifiScanAsync` and call `system::wifi::requestWifiScanAndWait(timeout, &target).await` from a caller-owned Tokio runtime with time enabled. Use a recent `wifiScanTarget` for the native provider. `wifiScanObservation` preserves evidence: NetworkManager has a later LastScan value, Windows has an ACM completion notice, and CoreWLAN has a returned native result-set count.

No common causal-completion, fresh-cache or authorization verdict is invented. The Mac shared path remains count-only; use its separate explicit results operation when deliberately copying identities.

Linux uses its existing async D-Bus observer. Windows/Mac work runs on the caller's Tokio blocking pool, with target sizes bounded before owned worker copies. No private runtime, global worker registry, automatic cache read, retries or fallback are created. The host owns concurrency/pool limits and runtime shutdown.

Native returned errors keep their typed provider causes and cleanup diagnostics through the shared function.

The original monotonic deadline covers queueing and native execution/cleanup. An atomic execution gate lets queue expiry/cancellation prevent work that has not started. A deadline timer returns `wifiScanDispatchError::queueDeadlineExpired` while the pool is still occupied; that error means the backend operation was not entered.

A worker that starts too late also refuses native execution. Once work has started, native calls are cooperative and can outlast the budget; the shared future keeps waiting for the eventual native outcome/cleanup rather than pretending RF work was cancelled. Caller runtime rescheduling/join delivery can add latency without erasing valid native evidence.

Dropping the future requests abort of queued work, with a race against starting. Started blocking work continues, and its result/cleanup diagnostics are discarded if nobody awaits it.

Keep the future alive to retain them. Runtime shutdown can wait for started blocking calls; host shutdown timeouts stop waiting but do not kill those calls. A worker join failure returns `wifiScanDispatchError::workerFailed` with unknown native outcome, without copying the panic payload; the host's panic hook/logging remains separate. Do not blindly retry indeterminate outcomes.

Run this process-scope API in the ordinary-user app/client, not a privileged broker relying on thread impersonation. On Windows it checks the thread actually polling before offload and the worker before native entry: a thread token is rejected, and an unverifiable token query fails closed with a native code.

It reads no token attributes or credentials and changes no token. This does not capture identity at future construction, attest process privilege or authorize a remote UI; broker authorization stays the host's responsibility. Other thread-local scopes, such as manually changed namespaces, are not automatically propagated by an async runtime.

Foreign providers return Unsupported, invalid timeout/copy bounds fail before native work, and no RF gate is run by ordinary tests. Real native RF/permissions/identity/lifecycle execution remains pending.

## NetworkManager saved-profile activation

Optional `wifiControl` exports `control::wifi::activateNetworkManagerProfile`. Supply the current native unique owner, exact saved profile path and exact device path. The provider compares the existing owner and submits ActivateConnection with automatic AP selection. It does not read secrets or create profiles; native secret agents and permissions still apply. It can replace an existing active connection.

Receipt contains native owner and active-connection object path, not association, IP or Internet readiness. The selected profile’s type/security is enforced by NetworkManager; this explicit provider API is not a Wi-Fi-only validator. One total deadline covers connection/lookup/submission waiting; timeout cannot retract an attempted activation.

No elevation, retries, disconnect-on-timeout or rollback. Profile paths are sensitive in Debug. Native live activation and completion observation remain unverified.

`wifiControl` also exposes `connectWindowsProfile`:explicit native interface GUID and existing saved profile name. It requests infrastructure/profile mode without reading credentials or creating profiles. The native session is closed after submission; receipt is request acceptance only. No connection-completion observation or disconnect-on-timeout.

Native authorization and profile policy apply. On close failure after accepted submission, error evidence retains acknowledgement. If both the operation and close fail, the original operation error takes precedence.

### macOS exact cached-network association

`associateMacosNetwork` takes an explicit interface, raw SSID, unicast BSSID and expected open/WPA2-personal/WPA3-personal security. Password is a separately borrowed optional string, excluded from request metadata and errors. Native NSString/framework copies are not guaranteed zeroized. WPA2 currently accepts ASCII passphrases8..63 bytes or64hex keys; WPA3 accepts UTF8 credentials1..63 bytes. Enterprise and WEP require separate future support.

The adapter reads bounded native cache without an active scan, refuses missing/private identities, security mismatches and duplicate matches, and retains the selected network during association. Advertised security is not proof of AP identity. CoreWLAN may prompt for administrator approval and can block beyond the deadline.

A successful native association does not establish IP/Internet readiness. No automatic profile/keychain edits are requested, but native persistence behavior is not runtime-verified.

`macosAssociationError` retains attempted/acknowledged status and bounded native error domain/code, without localized descriptions or userInfo. A late operation may have changed the current connection; no rollback or automatic disconnect is performed. Native macOS runtime qualification remains pending.

`disconnectWindowsWifi` explicitly submits WlanDisconnect for one current native interface GUID. It is never called automatically on connection timeout. Native acceptance does not prove completed disconnection; applications may lose connectivity. Native authorization applies. No retries, profile deletion or rollback; close failures after acceptance retain acknowledgement evidence.

`disassociateMacosWifi` explicitly calls CoreWLAN disassociate on one current named interface. Its native method returns void:the receipt’s nativeCallReturned field is not confirmation of disconnection. A late call can have acted; error evidence retains attempted=true and nativeAcknowledged=false.

No automatic timeout disconnect, profile deletion, retry or rollback. Completion must be observed separately.

`deactivateNetworkManagerConnection` accepts a pinned native owner and explicit active-connection object. It submits DeactivateConnection without deleting a profile or shutting down the device. It can interrupt connectivity; native authorization applies. Receipt success means acknowledgement only, not completed disconnection.

Total deadline covers waiting, not remote cancellation. Never retry or deactivate implicitly after an activation timeout.

`getNetworkManagerConnectionState` reads State from one pinned active-connection object. It preserves unknown numeric states, checks the service owner before and after the query, and bounds waiting with one deadline. Missing objects and owner loss are errors, never inferred disconnections. An activated value describes NetworkManager state; it does not prove Internet access, every historical transition, or causation by your request.

## Bounded NetworkManager connection observation

With `wifiControl`, call `control::wifi::observeNetworkManagerConnection(timeout, &receipt)` on a worker thread for an already-returned active connection. It reads a baseline then retains native `StateChanged` state/reason pairs during the remaining window. Unknown native values stay explicit. It does not activate, disconnect, read secrets or test Internet access.

Success means the window ended with a baseline available; it does not mean connection completion. Baseline and queued signals are not atomic: `baselineOrderingUncertain` is explicit. Events before subscription and events still queued at the deadline are outside returned evidence. There is no complete timeline or request-correlation guarantee.

Callers must not treat an earlier queued activated event as proof of current connectivity.

Provider loss, stream failure, invalid evidence and retention limits return an `io::Error` containing `networkManagerObservationError`; downcast its inner error to inspect `partial` and `stop`. A deadline before the baseline returns the same typed partial error. Limits are 128 retained events, 4096 bytes per decoded signal and 1 MiB retained signal framing; each subscription queue holds at most eight messages.

Native transport allocation occurs before decoder size checks. Separate command/signal connections avoid signal backpressure blocking query replies, but do not guarantee loss-free delivery. Windows/macOS return Unsupported for this provider-specific operation.

## Bounded Windows connection observation

Enable `wifiControl` and call `control::wifi::observeWindowsConnection(timeout, interfaceGuid)` on an ordinary worker thread. Select an explicit GUID from current WLAN interface metadata. The operation registers only ACM notifications, reads an interface-state baseline, and collects up to 128 selected connection events during the remaining window.

It does not connect, disconnect, scan or read profiles/credentials. Event records exclude profile names, SSIDs and XML.

Success means the window ended, not that a connection succeeded or Internet access exists. Native connection codes/reasons/mode/BSS/security/flags stay explicit; an attempt-failure notification need not be the final outcome. Events are interface-scoped and cannot be correlated to a particular caller request.

Baseline and queued events are not atomic (`baselineOrderingUncertain`); events before subscription or queued at the window boundary are outside returned evidence.

Adapter removal, malformed evidence, the 128-event cap, or overflow of the eight-event callback queue produces an error containing `windowsConnectionObservationError`. Its `partial` retains the baseline and accepted events; `notificationLoss`, `nativeOsError`, `cleanupNativeError`, and `callbackStateRetained` preserve uncertainty.

Unregister/close occur outside the callback. If both native teardown operations fail, callback memory is retained to prevent use-after-free; the error reports this. Native setup and cleanup calls can exceed the cooperative window. Automatic retry, disconnect and elevation are never performed. Other platforms return Unsupported.

For a later ordinary-account Windows runtime check, run `tests/native/connection.ps1 -interfaceGuid '<current WLAN GUID>'` from the repository root. It checks native callback registration/teardown and three read-only observation windows. It makes no RF scan or connection-change request. A quiet window with zero events is valid; it does not qualify real transition, service-failure or callback-concurrency behavior.

This script has been prepared and compiled test targets link, but it has not been executed on Windows.

## macOS hints and unified connection observation

With `wifiControl`, `control::wifi::observeConnection(timeout, &target)` dispatches explicit `connectionObservationTarget` values: `networkManagerActive(receipt)`, `windowsInterface(guid)`, or `macosInterface(name)`. Match the returned `connectionObservation` provider variant.

Errors preserve the provider's existing typed partial evidence without wrapping it in a different error. A provider unavailable on this OS returns Unsupported. The API does not guess targets or make different OS evidence interchangeable.

`observeMacosConnection(timeout, name)` uses its own CoreWLAN client and delegate, without replacing the application's shared-client delegate. It subscribes to link/power changes, reads a scalar power/service-active/mode baseline, and retains up to 128 hints through an eight-item callback queue.

It never reads SSID, BSSID, profile XML or credentials. A change hint contains no new link state, reason code or request token; `reportedServiceActive` is not association or Internet readiness, and power `offOrError` remains ambiguous.

Call from a worker while the host's native event loop runs. Apple documents `com.apple.wifi.events` for event monitoring; the embedding application's signing/entitlement configuration must satisfy the OS. The crate does not install entitlements, sign the host, request consent, start a GUI event loop or bypass native restrictions.

Subsystem interruption/invalidation stops the window with explicit partial evidence; no automatic resubscription follows. Registration/cleanup native NSError domain/code are separate from POSIX errors and exclude descriptions/userInfo. Failed cleanup, queue overflow, malformed hints and retention caps remain errors.

Native calls can exceed the cooperative window. Baseline/event ordering and events before subscription/queued at the boundary remain uncertain.

For later macOS qualification, build `cargo build --locked --features wifiControl --example connection` on the Mac. Inspect the template `tests/native/wifi.entitlements` and use the host's appropriate signing configuration; merely declaring a key does not prove that macOS grants it. Do not modify the system trust store.

Run `sh tests/native/connection.sh /absolute/path/to/target/debug/examples/connection en0` with an actual Wi-Fi interface name. The Rust example runs the main Core Foundation loop while three read-only worker windows execute. It prints only event counts. A quiet window can prove setup/baseline/cleanup, not delivery of a real transition.

Native macOS signing, selectors against the Apple SDK, callback threading and real transition/subsystem-loss behavior remain unverified here.
