# Network configuration

[Usage index](../usage.md)

## On this page

- [Explicit interface MTU changes](#explicit-interface-mtu-changes)
- [Explicit native route add/delete](#explicit-native-route-adddelete)
- [Runtime address creation](#runtime-address-creation)
- [Linux runtime DNS servers](#linux-runtime-dns-servers)

## Explicit interface MTU changes

Enable `interfaceControl` and use `control::interfaces::setInterfaceMtu(timeout, &target, mtuBytes)` only after authorizing an explicit request. Targets retain native scope: `interfaceMtuTarget::linuxLink { interfaceIndex }`, `windowsIpInterface { interfaceLuid, family }` or `macosLink { interfaceName }`.

Windows `family` is `system::addressFamily`; its per-family network MTU differs from Linux/macOS link MTU. A foreign target returns Unsupported. No prompts, elevation, automatic retries, persistent profiles or automatic rollback are added.

Success returns `interfaceMtuReceipt` with the requested value and target, acknowledging native success at that point. It does not guarantee persistence, future state, connectivity or interface lifetime. Native device limits/privileges apply; MTU changes can disrupt connections or protocol state.

Linux indices/macOS names can be reused; Windows LUIDs are not retained device handles. The embedding application must authorize target and value and handle manager/device changes. Raw target/receipt Debug can expose interface identity.

Windows reads the current native IP-interface row before changing NlMtu (and setting IPv4 SitePrefixLength to zero as required by the OS). This is a whole-row update: it can overwrite concurrent changes, so the host must coordinate writers. macOS sets FD_CLOEXEC after opening its ioctl socket; hosts must coordinate concurrent fork/exec. No network payload is sent explicitly.

Errors retain `interfaceMtuError` with `submissionAttempted`, `nativeAcknowledged` and optional native OS code. Cooperative timeout cannot undo a started change. Late success/failure becomes TimedOut while keeping the native acknowledgement/code. Missing acknowledgement is not proof of no change; inspect state before deciding on retry or restoration.

Windows/macOS runtime behavior remains pending native verification; Linux change/restoration was verified only on disposable virtual interfaces.

### Explicit administrative up/down

With `interfaceControl`, call `control::interfaces::setInterfaceAdminState(timeout, &target, state)` with `interfaceLinkTarget::linuxLink { interfaceIndex }`, `windowsLink { interfaceIndex }` or `macosLink { interfaceName }`, and `interfaceAdminState::up/down`. Success returns `interfaceAdminReceipt` acknowledging native administrative state, not carrier, Wi-Fi power, internet connectivity, device removal or later state.

Foreign targets return Unsupported. Target indices/names are not retained device identities; raw Debug exposes them.

The caller must authorize and coordinate the change. Bringing an interface down/up can terminate connections, remove addresses/routes or trigger native protocol traffic. Restoring the administrative bit may not restore every side effect. No elevation, persistent profile, retries, target selection or rollback are performed. macOS preserves retrieved non-UP flag bits but its read/modify/write can race concurrent writers; the host must coordinate them.

Linux sends an IFF_UP-only kernel flag mask, while Windows uses its native administrative status setter.

`interfaceChangeError` retains attempted/native-acknowledged/raw-code evidence with cooperative deadline semantics. A timeout does not retract a change; inspect state before recovery. `interfaceMtuError` remains a compatibility alias to this same concrete error type.

Linux native toggle/restoration passed on disposable virtual interfaces only. Windows/macOS implementations and explicit later-run native fixtures are prepared; native runtime behavior remains unverified.

### Explicit native route add/delete

Enable `routeControl` (also enables native route inspection and interface control) and call `control::routes::changeRoute(timeout, &spec, routeAction::add/delete)`. `routeSpec` uses a canonical destination/prefix, optional same-family next hop (None means on-link intent) and provider-specific context: Linux interface index/table/nonzero priority, or Windows LUID/route metric offset.

Host bits and invalid selectors fail before changes. macOS context uses explicit interface index and scoped/global routing key; foreign contexts return Unsupported.

Add requests exclusive creation rather than replacement. Linux deletion first requires a complete bounded snapshot with one matching supported static single-path route; multipath, ambiguous or unmodeled shapes are refused. That preflight is not atomic with deletion: coordinate route writers.

Windows deletes by prefix/next-hop/interface; its metric is not a deletion guard. Names, indices, LUIDs and receipts do not establish ownership or retained lifetime. Raw Debug exposes route addresses/selectors.

The host must authorize both operation and full target. Native changes can disrupt routing, native protocol traffic and connections; managers can revert them. No elevation, retries, flush, persistent profile or automatic rollback occurs. `routeChangeError` aliases common `control::networkChangeError`, preserving attempted/acknowledged/native-code evidence and late TimedOut outcomes.

**Missing acknowledgement does not prove no change.** Linux disposable-namespace direct/gateway IPv4/IPv6 proof passed; Windows code/test executables are compile-checked, with native runtime pending.

macOS route changes use `routeChangeContext::macos { interfaceIndex, interfaceScoped }` with a nonzero native16-bit index. Native scope differs from Linux table and Windows metric. Both add/delete preflight a complete bounded route snapshot; existing/ambiguous add keys or unsupported delete shapes are refused.

This is not atomic with mutation: coordinate native route and IPv6-scope writers. Scoped IPv6 destinations require explicit interface scope; gateway zones use the selected interface and native embedding mode. Native SDK layout/runtime validation remains pending.

A full macOS routing-socket write acknowledges the native operation. Creation then checks the resulting supported route/interface shape with a bounded snapshot. Post-write query/scope failures keep `nativeAcknowledged=true`; a route may already exist. **Do not retry or undo blindly.** Native route changes can affect derived cache entries/protocol state; no ownership or future-state guarantee. No automatic profile writes, probes, listeners or elevation are added.

### Runtime address creation

Optional `addressControl` exports `control::addresses::addInterfaceAddress`, `addressSpec` and explicit native `addressTarget`. Linux, Windows and macOS creation support unicast IPv4/IPv6 and preserves host bits. Linux/Windows reject duplicates natively. macOS checks a bounded snapshot before its alias ioctl; that check can race a concurrent writer, allowing an existing alias to be updated.

Coordinate native writers. Receipts mean acknowledgement only. Prefix routes/source selection may change; no DHCP/profile changes are explicitly requested. Native DAD may remain pending.

Windows `removeInterfaceAddress` checks the exact native row for matching prefix, manual origins and infinite lifetimes, then deletes by native address/interface keys. The check races concurrent writers and does not prove ownership; coordinate configuration writers.

Linux removal uses a bounded complete native address dump, refuses peer/unknown/finite-lifetime shapes and primary IPv4 deletion with same-prefix secondary addresses, then submits explicit local/address/prefix selectors. This preflight also races other writers. macOS removal checks exact address presence and native prefix; IPv6 additionally requires known manual flags and infinite lifetimes.

IPv4 native queries do not establish creator or lifetime. These checks race other writers and do not prove ownership. Windows uses explicit interface LUID and manual prefix/suffix origin, preserving the native initializer’s infinite lifetimes and ordinary source-selection behavior.

Errors can carry `control::networkChangeError`; do not blindly retry an attempted request.

### Linux runtime DNS servers

Optional `dnsControl` exposes `control::dns::setResolvedDnsServers` with a `resolvedDnsRequest` containing an explicit Linux interface index and one to64 unicast server addresses. It replaces that link’s runtime systemd-resolved server list, pinned to the existing service owner. It does not activate a missing service or edit resolver files.

Domains, routing policy and encrypted-DNS settings are separate. Other network managers can overwrite the list; acknowledgement does not establish effective resolver policy.

One total deadline covers connection, owner lookup and request waiting. Timeout stops waiting; an attempted request can still apply. Inspect `networkChangeError` before deciding recovery, and never blindly retry or reset the link. No automatic elevation, retry or rollback. Non-Linux hosts return Unsupported for this provider. Debug includes server addresses; apply host logging controls.

### Windows static adapter DNS servers

`dnsControl` also provides `setWindowsDnsServers` with `windowsDnsRequest`:explicit interface LUID, `windowsDnsFamily` and one to64 same-family numeric servers. Link-local IPv6 servers are currently rejected because no native scope syntax is exported. The adapter converts LUID to native GUID and dynamically detects the setter; missing exports return Unsupported.

Only static NameServer and family flags are selected. Domains, search lists and registration settings are not explicitly changed. This is a Windows native static setting, not the Linux runtime-only contract.

Synchronous native calls cannot be cancelled; a late successful call reports acknowledged change evidence. No implicit reset, elevation, retry or rollback. Coordinate configuration writers. Windows live mutation/recovery qualification remains pending; use a disposable test environment.

### macOS persistent service DNS servers

`setMacosDnsServers` accepts an explicit existing service ID and numeric servers. It requires an existing DNS protocol configuration, locks preferences without waiting, preserves other dictionary entries and replaces only ServerAddresses. It commits persistent preferences and separately requests active application. No automatic protocol creation, elevation or rollback.

On failure inspect `macosDnsChangeError`:preferencesCommitted, applyAcknowledged and cleanupFailed are independent evidence. A failed apply or late deadline can leave committed settings. IPv6 link-local servers are currently rejected. Native calls are synchronous and cannot be retracted. Live macOS qualification and exact restoration testing remain pending; do not assume acknowledgement means effective resolver use.
