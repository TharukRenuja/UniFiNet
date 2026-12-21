# Native validation

Use these commands to verify the SDK on the OS and architecture where your application will run.

## Prerequisites

- **All platforms.** Use an ordinary account, Git, Python 3.11 or newer, Rust, and a native linker. Run from the SDK checkout. Keep `Cargo.lock` and use `--offline` after caching dependencies.
- **Windows.** For MSVC targets, install Visual Studio Build Tools and the Windows SDK. Use PowerShell if running a Windows-specific fixture.
- **macOS.** Install Xcode Command Line Tools and select the native Rust target for the intended architecture.
- **Linux.** Install the development libraries needed by the selected features. For example, native capture needs libpcap, and building `trafficObserve` needs a BPF-capable Clang toolchain and libbpf.

## Choose a group

```sh
python3 -I tests/native/verify.py --group system
python3 -I tests/native/verify.py --group system --build
python3 -I tests/native/verify.py --group system --run
```

On Windows, use `py -3 -I` in place of `python3 -I` if needed. **Plan** prints the commands, **build** compiles the selected fixtures, and **run** executes them. For the ordinary-user suite and JSON summary, see [Check a machine](check.md).

| Group | Platforms | Checks and effects |
| --- | --- | --- |
| `routing` | All three | Route/next-hop/rule library and inspection/validation fixtures; mutating namespace tests stay ignored. |
| `diagnostics` | All three | Diagnostic validation/local TCP checks and ICMP models; active echo fixture stays ignored. |
| `core` | All three | Default-feature library/accounting tests; no native collection. |
| `system` | All three | Routes, neighbors, interface counters, process lifetime/inventory, descriptor/socket details, bounded process socket batches and TCP info. Reads host metadata; uses controlled local sockets/processes. Unsupported native operations remain explicit. |
| `protocols` | All three | TCP/UDP, asynchronous transports, TLS, SMTP, IMAP, MQTT, framing, local IPC, pinned-key SSH/SFTP, explicit/implicit FTPS, WebSocket, QUIC and HTTP/3 local fixtures. No real accounts/mail/remote transfers. This selects named fixtures, not all protocol capabilities. |
| `policy` | All three | Library, shared policy recovery, encrypted-checkpoint storage and one-shot approval tests (`policyStore,policyKeys,policySecret,policyKeychain,hostPolicy`), no native rules installed. Storage exercises private POSIX files on Linux/macOS and native private-file fixtures on Windows; compilation is not runtime evidence. |
| `macosSdk` | macOS only | Existing filter/XPC SDK and library gates. Runs setup/parser fixtures; `--build` is unavailable for this group. No signed service/extension activation. |
| `vpn` | All three | VPN control and macOS Personal VPN library/model/private-bus fixtures; no native preference load, start, stop, disconnect or dial. Native RAS inventory remains ignored. Production native execution is separate. |
| `windowsPacket` | All three | Shared packet quota/ledger and library fixtures, with Windows driver fixtures left ignored. Build compiles native Windows code only when run on Windows. No DLL loading, capture or elevation; explicit driver probes and traffic gate remain separate. |
| `windowsIpc` | Windows only | Build-only local-server target, or native current-SID single-instance pipe/token/restoration fixture. No elevation. Its existing PowerShell script does not accept `--offline`; pre-cache first. |

## Native script effects

**Review a script before running it.** Some scripts exercise native changes outside the ordinary-user suite.

| Script | Scope and effects |
| --- | --- |
| `verify.py` | Plan/build/named ordinary-user groups or cross-platform --suite. Suite execution writes a unique summary under reports/; raw console/endpoint output is not persisted. Privileged/mutating provider gates remain separate. See [Check a machine](check.md). |
| `protected.py` | Linux read-only audit of an already root-controlled executable with explicit SHA256, readelf and native loader-cache dependency closure. Default audits only; explicit --stage adds protected copying. Never executes the audited file, elevates, loads BPF or starts services. Rejects writable paths, untrusted loader/cache and search/plugin directives. Snapshot only; runtime dlopen/configuration and subsequent privileged changes remain outside the audit. |
| `collector.py` | Default prints a plan. Explicit --run under protected root-installed script/helper stages a reviewed binary, creates an owned cgroupv2 leaf, runs the ignored live fixture or --crash checkpoint, checks kernel object absence and removes the empty leaf on success. Private evidence retained. Disposable VM, native BPF/NET_RAW privileges and independent outer supervisor required; this is an opt-in qualification fixture. |
| `protocols.sh`, `protocols.ps1`, `framing.sh`, `framing.ps1`, `smtp.sh`, `smtp.ps1`, `imap.sh`, `imap.ps1`, `ssh.sh`, `ssh.ps1`, `sftp.sh`, `sftp.ps1`, `ftps.sh`, `ftps.ps1` | Ordinary-account in-memory/loopback fixtures, disposable credentials; owned local sockets/tasks should exit. Not real external-service tests. |
| `flows.sh`, `flows.ps1` | Pure policy tests/example; no enforcement. |
| `admission.sh`, `admission.ps1` | Ordinary-user private Unix socket/native UID or Windows local pipe/native SID checks; temporary endpoint lifetime only. The token fixture is separately selected by the shared `windowsIpc` group and by the local IPC protocol tests. |
| `process-list.sh`, `process-list.ps1`, `process-tcp.sh`, `tcp-connections.sh` | Read-only inventory and own process/child/loopback measurement. Last two require Linux. Process-list includes bounded socket batches. No elevation or process termination outside owned fixtures. |
| `tcp-info.sh`, `tcp-info.ps1` | Native C layout syntax checks plus loopback queries. Apple SDK/POSIX C compiler or Windows SDK Developer PowerShell. |
| `dns.sh`, `dns.ps1`, `address.ps1` | Native dictionary/field construction only; no DNS/address setter. |
| `filter.sh`, `xpc.sh` | macOS SDK/build/setup fixtures. No extension/service activation. `filter.m`, `filter.swift`, `packet-abi.m`, `xpc.m`, `xpc.swift` are helper sources, not installers. |
| `signed.py`, `xpc.rs` | macOS explicit signed synthetic Mach-service proof and its ignored test roles; keychain approval possible. Exact job/process/Rust-state cleanup checked; private retained assets on unresolved cleanup. |
| `kinds.sh`, `kinds.ps1`, `vpn.sh`, `ras.ps1` | Native read-only type or configured-service inventory. Mac scripts require SDK where specified. No VPN dial/hangup or link change. Results can expose local configuration; keep logs local. |
| `wifi.sh`, `connection.sh`, `connection.ps1` | Mac exact cached-selection fixture, Mac already-built/signed read-only observer for an explicit interface, Windows explicit-interface callback/observation. No active scan/connect/disconnect. `wifi.entitlements` is signing input, not permission approval. |
| `shaping.sh` | macOS tool/SDK declaration preflight only. Does not read rules, configure pipes or prove shaping. |
| `icmp.sh`, `icmp.ps1` | Explicit loopback ICMP request. Requires proof environment/switch and OS permission; never elevates or changes ping permissions. No wider scan. |
| `mtu.sh`, `mtu.ps1`, `link.sh`, `link.ps1` | Explicit `--allow-change`/`-AllowChange` and dedicated disposable adapter. Changes MTU/admin state; can disrupt routes/addresses. Record originals and independently verify restoration even on failure. Native authorization required. |
| `address-change.sh`, `address-change.ps1`, `routing.sh`, `routing.ps1` | Explicit dedicated interface/LUID and unused address/route with allow-change switch. Native configuration changes; verify removal and original state independently. Never use default/production routes. |
| `application.ps1` | `-AllowLocalFilter`; temporary WFP application-scoped loopback-port filter. Native authorization and disposable VM; verify dynamic session/filter removal independently. |
| `qos.ps1` | `-AllowLocalFlow`; temporary qWAVE policy on controlled local sockets. Native qWAVE availability/authorization; no service installation/start fallback. Verify owned-flow cleanup. |
| `trace.ps1`, `trace.c` | Windows SDK compile by default; `-run` requests real ETW session/controlled UDP workload. Native authorization, independent external deadline and exact-session absence check required. No crash cleanup guarantee. Other Rust tracing examples have their own explicit `--run` gates. |
| `quotas.sh` | Linux exact ignored quota-readback fixture from a firewall-feature quotas test executable. Ordinary user, fresh user/network namespace, isolated loopback/quota changes; verifies native budget/consumption, replacement reset and cleanup. No durable quota recovery; use an independent bounded supervisor. |
| `recovery.sh` | Linux ordinary-account fixed ignored policy-recovery fixture; exact ignored-test presence checked before fresh user/network namespace creation. Private temporary checkpoints, namespace-local firewall/loopback changes and controller cleanup; in-memory revision authority only.  |
| `cgroup.sh` | Linux ordinary-account, explicit already-built firewall test executable, fresh user/network namespace. Requires Python 3, unshare, nft/libnftables, IPv6 loopback and a non-root existing cgroupv2 membership plus unrelated init.scope. Changes only isolated loopback/table state; reads existing cgroups, never moves tasks or creates groups. Checks normal table cleanup. |
| `next-hop.sh` | Linux ordinary-account exact prebuilt test executable; fresh mapped-user/network namespace. Selects only the explicit object/route, weighted-group or resilient-group fixture. Changes isolated loopback/documentation addresses and test routing objects; never host routes. Requires unshare, iproute2 and IPv6. |
| `tunnels.sh` | Linux explicit already-built binary in fresh user/network namespace, `/dev/net/tun` required. Temporary isolated TUN/TAP; verify process/FD/namespace cleanup. |
| `utun.sh` | Mac explicit unused utun name and `--allow-create`, privileged device creation. Inspect dedicated test and stage protected artifacts; verify device disappearance after owned descriptor closure. |
| `wintun.ps1` | Explicit trusted local DLL/name and `-AllowDriverChanges`. DLL executes native code; no automatic download. Driver/device creation changes, native authorization and disposable Windows environment; verify adapter/session/driver cleanup. |
| `queue.sh` | Explicit ordinary-user fresh mapped-user/network namespace; disposable veth devices, TBF loopback traffic timing and FQ-CoDel/FIFO create/read/duplicate/remove checks; 30-second external limit, no host queue changes. |
| `inbound.sh` | Explicit ordinary-user fresh mapped-user/network namespace; transient inbound rules and loopback test traffic only inside that namespace. |
| `inbound.ps1` | Explicit -AllowChange in an administrator disposable Windows VM; transient local inbound WFP filters and loopback probes; no elevation/service installation. |
| `route-lookup.sh` | Explicit isolated route lookup, or optional controlled IPv4/IPv6 UDP forwarding/capture; temporary veth interfaces, forwarding settings and routing rules confined to a fresh user/network namespace. |
| `priority.sh` | Linux isolated PRIO scheduler lifecycle with a prebuilt queue test executable. Changes only the fresh network namespace and verifies explicit removal. |

## Interpret coverage

**Build success establishes compilation.** A passing test run covers the selected fixtures on that host. Check Cargo's executed and ignored counts and keep unsupported operations visible.

**Use the deployed environment for privileged features.** Capture drivers, Linux BPF, Windows tracing and firewall, traffic control, VPN changes, and signed macOS providers require separate authorization and runtime validation. Use a disposable environment where appropriate. Ordinary groups leave these fixtures out.

**Test the consumer too.** Build and run the installed application with its release feature set. Check permission denial, unsupported providers, partial results, and resource cleanup as well as the successful path.
