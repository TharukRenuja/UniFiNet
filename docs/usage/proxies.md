# Proxy configuration

[Usage index](../usage.md)

## On this page

- [Process proxy variables](#process-proxy-variables)
- [Native proxy settings](#native-proxy-settings)
- [Explicit per-URL proxy resolution](#explicit-per-url-proxy-resolution)
- [Explicit Windows PAC resolution](#explicit-windows-pac-resolution)

## Process proxy variables

Enable `proxyInfo` and call `system::proxies::readProxyEnvironment()` for a bounded snapshot of recognized variables in this process. The provider is explicitly `processEnvironment`. Unix queries both lowercase and uppercase HTTP/HTTPS/ALL/NO proxy names, retaining conflicts; Windows environment names are case-insensitive, so it queries the four uppercase forms once.

Names describe the queried variable, not a normalized proxy scheme. Unset values are absent, empty values remain present, and raw `OsString` data is preserved without URL validation.

This does not read desktop/system settings, impersonate another user, evaluate PAC or bypass rules, select precedence, resolve a URL, or apply a proxy to any client. Uppercase `HTTP_PROXY` is returned as raw evidence even though some clients intentionally ignore it; callers must follow their selected client's security policy.

Sequential reads can race with environment changes. Values are copied by the OS API before enforcing limits of 64 KiB per value and 256 KiB total encoded bytes; this is not a hard native allocation cap.

Values can contain credentials, URLs and private bypass domains. Snapshot/variable `Debug` formatting redacts values. The public `value` field deliberately exposes the raw data to the caller; directly printing or serializing that field is not redacted. The library performs no logging, storage or network requests and does not claim encryption or memory erasure.

### Native proxy settings

With `proxyInfo`, `system::proxies::readProxyConfiguration(timeout)` reads provider-tagged native settings. The first provider returns `nativeProxyConfiguration::windowsCurrentUser`, with auto-detection enabled state, optional raw native proxy/bypass lists and an optional PAC URL. It calls `WinHttpGetIEProxyConfigForCurrentUser`; it does not resolve a target URL, run PAC/WPAD, impersonate a desktop user, apply configuration or fall back to environment variables.

Linux currently returns `Unsupported` for this operation; process-environment inspection remains separate on every OS. macOS uses its own provider below.

Windows uses the caller's native identity context. A service is not automatically the logged-on desktop user and may have different or missing settings. `ERROR_FILE_NOT_FOUND` remains a native error, not an invented direct-connection policy. Null native strings become `None`; empty strings remain `Some(empty)`, and raw UTF-16 is preserved in `OsString`.

Returned strings are released through the documented `GlobalFree` allocator. Reads enforce at most 32768 UTF-16 units per native string including its terminator; the OS allocation occurs before these checks.

Timeout must be nonzero and representable. It is a cooperative synchronous deadline checked around native work, not hard cancellation; use a worker thread. Configuration `Debug` prints presence flags and redacts raw strings. Accessing or separately printing/serializing public raw fields is still sensitive.

Windows native code and fixtures compile/link, but real settings, allocator cleanup and service-context behaviour have not been exercised here.

On macOS, the result is `nativeProxyConfiguration::macosDynamicStore { settings }`, from the raw global `State:/Network/Global/Proxies` entry. This deliberately avoids the normalization and ambiguous empty fallback in `SCDynamicStoreCopyProxies`. Missing/read failures retain a `proxyProviderError` as the I/O error's source, with the native SystemConfiguration status; a missing key is not converted into direct-connection policy.

The macOS view retains stored HTTP/HTTPS/SOCKS enable flags, hosts and ports independently, including disabled/incomplete entries and port zero. It also exposes optional PAC enable/URL, script-presence only, auto-discovery, simple-host exclusions and exceptions. Script contents are neither returned nor executed.

Unknown keys identify unhandled data; nested interface/service/supplemental settings are not flattened or interpreted. This is a raw global state snapshot, not user preferences or a per-URL proxy decision.

macOS validates native types, exact integer flags/ports, UTF-16 and NULs. Limits are 128 dictionary keys, 1024 exception entries, 32768 UTF-16 units per string, 255 per key, and 131072 copied units total. Native dictionary allocation occurs before these checks; unknown values are not recursively copied.

Debug output redacts values and key names. The library and actual macOS test sources compile; real macOS execution, SDK assertions and cleanup behaviour remain unverified.

### Explicit GNOME proxy settings

Enable `gnomeProxy` for `system::proxies::readGnomeProxyConfiguration(timeout)`. On Linux this reads the caller's GSettings backend using the GNOME proxy schemas and returns `nativeProxyConfiguration::gnomeGSettings`. It does not detect the active desktop or replace the generic Linux `readProxyConfiguration` unsupported result.

Other OSes return `Unsupported` for this explicit provider. The separate feature requires native GIO and adds no dependency to the default or environment-only build.

The view contains provider-evaluated mode, same-proxy flag, PAC URL, bypass entries and HTTP/HTTPS/FTP/SOCKS host/port records, including empty hosts and zero ports. It also returns the stored HTTP authentication flag; username/password keys are not requested or returned. The unused HTTP `enabled` key is not interpreted.

No PAC is fetched/executed and no client configuration or desktop setting is changed.

Values can include schema defaults and administrative/backend policy. They do not prove explicit user writes, successful reads from every backing store, application behaviour or a universal Linux proxy policy. Sequential reads can race. Missing/incompatible schemas, paths or key types fail before native getters; ports must fit 0..=65535.

Limits are 64 KiB per copied UTF-8 string, 1024 bypass entries and 256 KiB total copied strings, after native value allocation. Timeout is cooperative; native work can return late. Run synchronous inspection on a worker.

Debug output redacts stored strings. Tests use synthetic schemas and an explicit in-memory backend, including a schema without credential keys. A separate ordinary-user host read passed with only redacted counts; this does not establish GNOME as the host's effective application policy. KDE settings and per-URL resolution remain separate capabilities.

### Explicit per-URL proxy resolution

Enable `proxyResolve` for `system::proxies::resolveProxyForUri(uri, timeout)`. Linux uses the GIO-selected native resolver; macOS asks CFNetwork for the system proxy candidates for that URL. Both preserve the native candidate order and raw URIs, including direct and PAC candidates.

Windows currently returns `Unsupported` for this operation. This is separate from inspecting settings and does not identify universal desktop or application policy. CFNetwork may perform PAC/DNS/network work synchronously; the timeout is cooperative and cannot cancel native work already in progress.

No proxy settings are changed. Returned proxy and PAC URLs may reveal internal endpoints; avoid logging them.

This is an active operation: native providers may perform PAC/WPAD, DNS or network work and receive the target URL, including its path/query. Run it in an ordinary-user worker outside the privileged broker. The target must be an absolute host URL without inline credentials or control bytes, at most 8192 bytes before/after maintained URL-parser normalization.

No target connection is opened by the wrapper. Native provider work is synchronous and not hard-cancellable; the cooperative timeout rejects late results but cannot stop an in-flight native call. A worker protects responsiveness, not provider execution time or memory.

Candidates retain order, duplicates, unknown schemes and explicit `direct://`; there is no synthetic direct fallback. They remain raw native data for a caller-selected client to validate and apply. Limits are 128 candidates, 64 KiB per string and 256 KiB total, after native allocation. Empty/oversized results fail rather than becoming direct connection.

Candidate strings may contain credentials. Debug output redacts them; direct access/serialization of public fields remains sensitive. Native errors retain domain/code through `proxyResolutionError`; their message is deliberately omitted because it can contain target/proxy secrets. The wrapper adds no logging or process-global factory changes.

Linux fixtures use a native simple resolver with synthetic data, validating proxy/bypass/SOCKS order, bounds, redaction and invalid targets. Host default-provider discovery, real PAC/KDE/libproxy/portal behaviour, hard cancellation and native Windows/macOS resolution remain unverified.

An isolated child also exercises the public default-resolver facade after confirming the forced native dummy provider. This verifies integration without using the host's active proxy policy; it is not a KDE/libproxy/PAC runtime proof.

## Windows current-user URL proxy resolution

With `proxyResolve`, `system::proxies::resolveWindowsProxyForUri(uri, timeout)` asks WinHTTP to resolve the caller's current-user/system proxy configuration for one HTTP(S) URL. It can evaluate configured PAC or WPAD and may perform DHCP/DNS/network work. It returns raw `windowsProxyResolution` fields in Windows syntax; do not treat those lists as portable URI candidates or universal application policy.

The generic `resolveProxyForUri` API remains Unsupported on Windows because WinHTTP's native alternatives and bypass semantics are not losslessly represented by `proxyCandidate`.

The caller's current identity and loaded profile determine visible per-user settings; this does not impersonate the desktop user. Domain credentials are not automatically sent for PAC retrieval. The call does not send the target request, apply the returned proxy, or change proxy settings. Timeout checks are cooperative around synchronous native calls; use a worker.

Native PAC/WPAD work can run late. This API requires Windows 10 version 1703 or newer for WinHTTP's static/autoconfig resolution options. Avoid logging returned proxy and bypass strings.

On Windows, an ignored manual test is available in `tests/proxies.rs`. Set `unifinetProxyTarget` to a non-sensitive HTTP(S) URL and run only `nativeWindowsSystemProxyResolution`; it may perform network discovery or fetch a PAC script. The test prints presence flags, not proxy values.

## Explicit Windows PAC resolution

With `proxyResolve`, `system::proxies::resolveWindowsPacForUri(uri, pacUri, timeout)` asks WinHTTP to evaluate one explicitly supplied PAC URL for one target. Both URLs must be bounded HTTP(S) host URLs without inline credentials, fragments or controls. Authorize/trust the script and target before calling: native evaluation may fetch script, perform DNS/network work and use OS service/cache policy.

This is independent of the default Linux GIO resolver and does not claim universal app settings precedence.

Options disable WPAD auto-detection, DirectAccess lookup and automatic domain-credential logon. No authentication retry, proxy application, global setting change or synthetic direct fallback is supplied. Script/login/native errors propagate as native OS codes. The target request itself is not sent by this resolver.

Results retain raw `nativeAccessType`, `nativeProxyList` and `nativeBypassList` in Windows syntax, including null/empty/unknown distinctions; do not reinterpret them as GIO proxy-candidate URIs. Debug redacts lists.

The owned synchronous session has positive bounded integer timeout values and explicit close acknowledgement. Whole-operation deadlines are cooperative: successful late results are rejected, native failures retain their codes, and native calls/cleanup can return late.

Use an independently supervised worker. Native strings are copied with32768-UTF16-unit bounds per list; native allocations and PAC engine memory precede these checks. No heap-erasure or native-cache clearing guarantee is supplied. Windows execution remains pending; other OSes return Unsupported.

## Inspect the Linux proxy resolver

`system::proxies::readProxyResolverType()` (proxyResolve, Linux) inspects GIO’s selected resolver type without submitting a URL lookup. It can initialize installed provider modules and has no hard initialization deadline. A libproxy module being installed does not prove it was selected, which settings it read, or what every application uses.

Other OSes return Unsupported. Use this before explicit resolveProxyForUri when diagnosing desktop-provider selection.

KDE manual settings can be resolved through the existing GIO/libproxy path when those native modules/providers are installed and selected. Native isolated Linux qualification covers manual HTTPS proxy, bypass and reversed bypass on libproxy0.5.12/glib-networking2.80.1. Unifinet does not force process-global provider selection in production.

PAC/WPAD, KConfig precedence and desktop-wide effective policy remain unqualified; see [native validation](../check.md) for the available checks.
