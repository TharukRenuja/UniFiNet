# Native validation handoff

Run from the standalone unifinet checkout. Python 3.9+, the Rust toolchain required by Cargo.toml/dependencies, Git and the platform linker are needed. Dependencies can download during the first build; use `--offline` once cached. Keep the lockfile unchanged. These are development checks, not an installer or a claim of complete platform support.

One entry point works on Windows, macOS and Linux:

```sh
python3 -I tests/native/verify.py --group system
python3 -I tests/native/verify.py --group system --build --offline
python3 -I tests/native/verify.py --group system --run --offline
```

On Windows use `py -3 -I` instead of `python3 -I` if needed. The first command only prints a plan. `--build` compiles/links without executing tests and ends with `state: built`. `--run` executes the selected group and ends with `state: passed` only if every child command exits successfully. A failure stops that group and returns nonzero. This does not assert that every crate feature ran, or that every test ran on an OS where it is conditionally absent. Read Cargo's passed/ignored counts. Plans, builds and source checks are separate from native execution evidence.

Use a non-elevated development account. The runner refuses root/elevated execution, installs no services, never adds `--ignored` to ordinary Cargo groups, and accepts no arbitrary forwarded command arguments. `windowsIpc` deliberately delegates to the existing ordinary-user admission script, which selects its one explicitly ignored SID fixture. No group requests a scan, interface change, privileged tracing, capture, firewall installation or tunnel creation. Protocol fixtures bind ephemeral loopback ports; system fixtures query local metadata and may create owned child processes/local sockets. OS TLS verification can follow native trust/revocation network policy.

| Group | Platforms | Checks and effects |
| --- | --- | --- |
| `core` | All three | Default-feature library/accounting tests; no native collection. |
| `system` | All three | Routes, neighbors, interface counters, process lifetime/inventory, descriptor/socket details, bounded process socket batches and TCP info. Reads host metadata; uses controlled local sockets/processes. Unsupported native operations remain explicit. |
| `protocols` | All three | TCP/UDP, asynchronous transports, TLS, SMTP, IMAP, MQTT, framing, local IPC, pinned-key SSH/SFTP, explicit/implicit FTPS, WebSocket, QUIC and HTTP/3 local fixtures. No real accounts/mail/remote transfers. This selects named fixtures, not all protocol capabilities. |
| `policy` | All three | Library, shared policy recovery, encrypted-checkpoint storage and one-shot approval tests (`policyStore,policyKeys,policySecret,policyKeychain`), no native rules installed. Storage exercises private POSIX files on Linux/macOS and native private-file fixtures on Windows; compilation is not runtime evidence. |
| `macosSdk` | macOS only | Existing filter/XPC SDK and library gates. Runs setup/parser fixtures; `--build` is unavailable for this group. No signed service/extension activation. |
| `windowsIpc` | Windows only | Build-only local-server target, or native current-SID single-instance pipe/token/restoration fixture. No elevation. Its existing PowerShell script does not accept `--offline`; pre-cache first. |

## Windows order

1. Use a disposable Windows development VM or your development laptop for ordinary-user checks. Install Rust with the intended native target/linker; MSVC builds need Visual Studio Build Tools and the Windows SDK. Developer PowerShell is needed for C ABI scripts using `cl.exe`. Keep Rust, SDK, architecture and target recorded; GNU cross-link success elsewhere is not MSVC/native runtime evidence.
2. Run `core`, `system`, `protocols`, `policy` with `--build` first, then `--run`. Resolve unavailable IPv6/native APIs or fixture failures rather than treating zero tests or Unsupported as coverage. System socket-batch tests cover current/controlled-child processes; they do not prove exclusive application ownership.
3. Run `windowsIpc --build`, then `windowsIpc --run` without `--offline`. Windows PowerShell must be on PATH and allow the reviewed local script under your policy; the runner never bypasses execution policy. This exercises token evidence/restoration after a read, current impersonation refusal and exclusive pipe lifetime. Revert-failure abort injection and all token races remain separate qualifications.
4. For native TCP_INFO layout use `tests/native/tcp-info.ps1` in SDK Developer PowerShell. Inspect the selected OS/SDK support and native errors.
5. Only after these checks, choose explicit privileged/mutating proofs from the inventory below in a disposable environment with a dedicated adapter. Build/review as an ordinary user; stage protected binaries before privileged execution. Legacy proof scripts that invoke Cargo are reference orchestration, not a production elevated launcher: do not elevate a writable checkout or its build scripts.

## macOS order

1. Use macOS13+ for signed XPC APIs, native Rust and Xcode command-line tools. Record `sw_vers`, `uname -m`, `rustc --version --verbose`, `xcrun --show-sdk-version` and commit/dirty state. Test each intended architecture; x86_64 source checks do not qualify Apple silicon.
2. Build/run `core`, `system`, `protocols` and `policy` as an ordinary GUI user. Native TLS dependencies require the Apple C toolchain. Run `macosSdk --run` after installing/selecting the SDK. This runs real SDK checks, including Security requirement parsing and Foundation interfaces, but no provider service or NetworkExtension.
3. Optional signed cross-process proof: `python3 -I tests/native/signed.py --team YOURTEAM10 --identity "Your Apple-issued signing identity"`. Read the signed-runner section in [verification](verification.md). It needs an existing trusted signing identity/private key in your keychain and can request native keychain approval. It signs copies, creates unique temporary GUI-user Mach jobs and transfers synthetic reports only. It does not install/activate a filter. Inspect `reports/xpc/<run>/summary.json`; unresolved cleanup retains exact job labels/assets. Never treat a timed-out/unavailable service as authentication success.
4. A real NetworkExtension host is a separate native integration: signed app/system-extension bundle, correct bundle identifiers/provisioning and filter entitlements, user/admin approval, configured policy, real start/stop/report callbacks and deactivation/uninstall. Do not disable SIP or weaken system security to pass a fixture. The synthetic XPC runner does not qualify these behaviors or real byte-count semantics.
5. Wi-Fi privacy/entitlements, managed VPN coverage, utun and shaping have separate conditions below. No passing SDK fixture establishes operational support.

## Existing script inventory

Paths below are under `tests/native/`. `.sh` scripts use `sh`; `.ps1` scripts use Windows PowerShell. Run from repository root unless the script explicitly relocates there. Review arguments and the corresponding source before a manual proof. The shared runner intentionally does not execute the mutating or privileged rows.

| Scripts | Scope, prerequisites and cleanup |
| --- | --- |
| `verify.py` | Plan/build/named ordinary-user groups above; no persistent evidence saved. |
| `protected.py` | Linux read-only audit of an already root-controlled executable with explicit SHA256, readelf and native loader-cache dependency closure. Default audits only; explicit --stage adds protected copying. Never executes the audited file, elevates, loads BPF or starts services. Rejects writable paths, untrusted loader/cache and search/plugin directives. Snapshot only; runtime dlopen/configuration and subsequent privileged changes remain outside the audit. |
| `collector.py` | Default prints a plan. Explicit --run under protected root-installed script/helper stages a reviewed binary, creates an owned cgroupv2 leaf, runs the ignored live fixture or --crash checkpoint, checks kernel object absence and removes the empty leaf on success. Private evidence retained. Disposable VM, native BPF/NET_RAW privileges and independent outer supervisor required; native execution pending. |
| `protocols.sh`, `protocols.ps1`, `framing.sh`, `framing.ps1`, `smtp.sh`, `smtp.ps1`, `imap.sh`, `imap.ps1`, `ssh.sh`, `ssh.ps1`, `sftp.sh`, `sftp.ps1`, `ftps.sh`, `ftps.ps1` | Ordinary-account in-memory/loopback fixtures, disposable credentials; owned local sockets/tasks should exit. Not real external-service tests. |
| `flows.sh`, `flows.ps1` | Pure policy tests/example; no enforcement. |
| `admission.sh`, `admission.ps1` | Ordinary-user private Unix socket/native UID or Windows local pipe/native SID checks; temporary endpoint lifetime only. The token fixture is separately selected by the shared `windowsIpc` group and by the local IPC protocol tests. |
| `process-list.sh`, `process-list.ps1`, `process-tcp.sh`, `tcp-connections.sh` | Read-only inventory and own process/child/loopback measurement. Last two require Linux. Process-list includes bounded socket batches. No elevation or process termination outside owned fixtures. |
| `tcp-info.sh`, `tcp-info.ps1` | Native C layout syntax checks plus loopback queries. Apple SDK/POSIX C compiler or Windows SDK Developer PowerShell. |
| `dns.sh`, `dns.ps1`, `address.ps1` | Native dictionary/field construction only; no DNS/address setter. |
| `filter.sh`, `xpc.sh` | macOS SDK/build/setup fixtures. No extension/service activation. `filter.m`, `filter.swift`, `xpc.m`, `xpc.swift` are helper sources, not installers. |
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
| `recovery.sh` | Linux ordinary-account fixed ignored policy-recovery fixture; exact ignored-test presence checked before fresh user/network namespace creation. Private temporary checkpoints, namespace-local firewall/loopback changes and controller cleanup; in-memory revision authority only. Full invocation and limits below. |
| `cgroup.sh` | Linux ordinary-account, explicit already-built firewall test executable, fresh user/network namespace. Requires Python 3, unshare, nft/libnftables, IPv6 loopback and a non-root existing cgroupv2 membership plus unrelated init.scope. Changes only isolated loopback/table state; reads existing cgroups, never moves tasks or creates groups. Checks normal table cleanup. |
| `tunnels.sh` | Linux explicit already-built binary in fresh user/network namespace, `/dev/net/tun` required. Temporary isolated TUN/TAP; verify process/FD/namespace cleanup. |
| `utun.sh` | Mac explicit unused utun name and `--allow-create`, privileged device creation. Inspect dedicated test and stage protected artifacts; verify device disappearance after owned descriptor closure. |
| `wintun.ps1` | Explicit trusted local DLL/name and `-AllowDriverChanges`. DLL executes native code; no automatic download. Driver/device creation changes, native authorization and disposable Windows environment; verify adapter/session/driver cleanup. |

## Results and limits

Return the commit, tracked/untracked changes affecting the build, exact command, OS/SDK/toolchain/architecture, passed/ignored counts, native errors and independently checked cleanup for the selected scope. Keep logs local and access-controlled: failed assertions can include addresses, PIDs or configuration. The shared runner prints commands/results to the terminal and does not create a protected evidence store. The signed runner has its own private evidence handling. Do not share credentials, private keys or network history.

The shared runner fails on a child exit error or interruption. It is not a watchdog, process-tree supervisor, crash-recovery manager or independent native resource-absence verifier. After interruption inspect owned child processes/endpoints; do not terminate unrelated processes or remove unrelated configuration. A passing ordinary group does not qualify the manual rows, ignored privileged tests, production installation or complete OS parity. Native failures require fixes; capture the failure instead of changing test expectations to pass.

## Linux socket-cgroup proof

Build as your ordinary account with `cargo test --locked --offline --features firewall --test firewall --no-run --message-format=json`. Select the absolute executable path from the matching test compiler-artifact record, then run `timeout 30 sh tests/native/cgroup.sh /absolute/path/to/firewall-test-executable`. Do not use sudo. A successful run reports one passed ignored test, selected explicitly by the script. Unsupported user namespaces, missing cgroup layout or unavailable nftables are prerequisite failures, not successful skips.

The script enables loopback only inside its new network namespace. It uses an existing socket cgroup and unrelated existing group to verify selector isolation; it does not change the host cgroup tree or host firewall. It also creates a disposable cgroup namespace on the test thread to verify replacement denial. After interruption check owned processes; the script itself is not a process-tree watchdog. This proof does not qualify cgroup migration, descendants, path recreation, host firewall-manager coexistence or production authorization.


Linux dedicated collector proof evidence: the ignored `dedicatedCgroupObservation` test (traffic target) emits a flushed collectorObjects JSON line only with `--nocapture`, containing its new kernel program/map/link IDs before the workload. A trusted protected runner must capture it and independently verify those resources disappear after exit/crash. This is not an executable sudo recipe: protected staging, independent deadline supervision and partial-attach failure evidence remain pending. Never remove objects merely by IDs printed in this record, which can be reused. A normal descriptor-release check does not prove kernel cleanup.


The same protected traffic-test executable has a separate ignored `collectorObjectsAbsent` role. A trusted supervisor sets unifinetTrafficProof=cleanupObjects and unifinetTrafficObjects to the captured collectorObjects JSON record, then selects `collectorObjectsAbsent --exact --ignored --test-threads=1 --nocapture` after stopping the workload. This requires native root authorization, independently looks up only recorded program/map/link IDs and closes temporary lookup descriptors immediately. It waits at most two seconds for successful lookups to disappear; only ENOENT counts as absence. EPERM/EACCES/unsupported/native failures fail verification. An independent supervisor deadline is still required.

The record must come from this run's trusted collector process, not a user-supplied list: syntax validation does not establish provenance. ID reuse may conservatively fail a cleanup check. The role never detaches, deletes or pins objects. It cannot verify partial attachment failure before evidence was emitted, cgroup removal, descendant processes, resource absence after the check, or that the protected runtime assets were staged correctly. No privileged execution of either collector role has been performed here.


Before a protected Linux collector launch, the runner can audit already protected assets with `python3 -I tests/native/protected.py /absolute/protected/test-executable <reviewed-lowercase-sha256>`. This audit can run as an ordinary account. The executable and lexical/resolved parents must be root-owned without group/other write permission; root-owned symlink aliases are checked through their targets and parents. The script checks the supplied hash, trusted readelf/ldconfig/cache/preload paths and the transitive DT_NEEDED dependency candidates. Nonempty loader preloads, RPATH/RUNPATH and audit/filter/auxiliary directives are deliberately unsupported proof prerequisites. It never runs ldd or the audited executable.

A successful audit is a point-in-time filesystem/dependency check, not approval to execute or a complete runtime confinement proof. The trusted runner must sanitize the launch environment, protect its own script/interpreter/configuration and staging directory, prevent concurrent privileged modification, supervise processes/cgroups and independently verify BPF cleanup. Runtime dlopen modules, NSS/config files and future system updates are outside this static closure. Native inspection commands have ten-second subprocess deadlines; captured output limits are checked after allocation. Do not use this helper as a general hostile-ELF sandbox or a substitute for a disposable VM. Opt-in staging is described below; collector-runner source exists below; native qualification and outer supervision remain pending.


### Explicit Linux protected staging

`protected.py --stage <absolute-reviewed-build> <reviewed-lowercase-sha256>` requires native root and isolated Python (`-I`); it never elevates itself. Before using this mode, a trusted administrator must place the reviewed script at a root-controlled path and invoke it using a protected Python interpreter in a trusted OS environment. The staging mode checks those paths and `/run`; running the user-writable repository script through sudo is deliberately rejected. This is a temporary proof facility, not an installer.

The source can be user-owned because only the explicitly reviewed byte hash is trusted. It is pinned with O_PATH/O_NOFOLLOW, checked as a bounded regular file, and reopened through its pinned proc descriptor before reading. The copy is bounded to128MiB, checked against the reviewed SHA256, flushed and restricted to0500 inside a new root-private0700 `/run/unifinet-proof-*` directory. Source modes, ACLs and executable capabilities are not copied. The staged ELF and dependency paths then pass the existing audit. Failure removes the owned staging directory; success returns its exact executable/directory paths for the later trusted supervisor. Retain control of those assets and remove only that directory after proof cleanup. No root staging run has been executed here; ordinary tests simulate the root guard/audit while checking real temporary file copying and rollback.

Staging alone does not create a cgroup, execute a test, supervise a deadline/crash or establish BPF cleanup. Runtime dependency/configuration changes, a privileged concurrent actor and the audit's static-closure limits still apply. Protect the reviewed hash/provenance independently; a hash supplied alongside an unreviewed executable is not approval.


### Opt-in Linux collector runner

Build the traffic integration executable as the ordinary account with the locked/offline trafficObserve build command, select its Cargo compiler-artifact path and record its SHA256 plus source revision/dirty state. A trusted administrator must review and place both `collector.py` and `protected.py` together at root-controlled paths, with a protected Python interpreter and a sanitized native environment. Running the repository scripts through sudo is rejected. Use a disposable VM with writable cgroupv2, cgroup.kill, BPF support, IPv4/IPv6 loopback and the privileges needed by the fixture (including CAP_NET_RAW).

Without --run, `python3 -I /protected/tools/collector.py /absolute/reviewed/traffic-test <sha256>` only prints its plan. Explicit --run requests one normal proof. Add --crash for a separate run that pauses the fixture after its BPF identity line, kills only the owned cgroup tree with cgroup.kill, requires SIGKILL exit, then invokes the independent absence role. Neither mode installs a service, changes firewall policy, mounts filesystems or changes controllers. The runner stays outside the dedicated leaf; only the exec child joins it. Environment inheritance is replaced with fixed proof variables; core dumps are disabled, output limited to1MiB and descriptors capped. A private staged directory retains executable, logs and result.json.

Normal fixture exit has a40-second wait; crash identity has15seconds, child reap5seconds and independent absence10seconds. Native process-start/pre-exec work and a stalled kernel can exceed these cooperative bounds. Run the complete runner under an independent trusted deadline/service supervisor, and inspect its exact retained scope after interruption. The runner cannot supervise its own SIGKILL, machine failure or a privileged actor changing its scope. The fixture's30-second watchdog is a fallback, not that outer supervisor.

Passed means the selected fixture/checkpoint succeeded, the independent kernel-ID verifier returned absence and the owned empty cgroup was removed. Missing IDs, permission errors, failed cleanup or a populated scope fail the run. On failure the runner attempts cgroup.kill and child reap, retains the owned scope and private evidence, and does not claim BPF absence. Partial attachment failure before identity output remains unqualified. Never delete unrelated cgroups/objects or retry from a timeout alone. Runner/parser/lifecycle model tests pass on this host; neither native root mode has been executed. Models do not qualify protected staging, native attachment, kill/cleanup, kernel byte semantics or host-manager coexistence.

Protected staging verifies the actual `0700` directory and `0500` executable modes instead of assuming chmod succeeded. If the filesystem ignores restrictive modes, staging fails and removes its owned temporary folder. Keep sensitive evidence on a filesystem that enforces access controls, and verify its resulting permissions.


Windows policy-key custody has a separate opt-in ordinary-account DPAPI fixture: `cargo test --locked --features policyKeys --test keys currentUserRoundTripAndBinding -- --ignored --exact`. It may initialize OS-managed account/profile state, does not create host files or install network rules, and requires current-user credentials/profile. The normal policy group leaves this fixture ignored; compile checks do not establish native execution. Verify recovered key authentication against the fixture's sealed policy, wrong binding/corrupt blob rejection and cleanup of owned buffers. This is account-bound blob protection rather than a named keystore or client authentication.


Windows policyStore library fixtures create dedicated test-owned temporary directories with native descriptors, perform encrypted replacement/reopen/locking/pending preservation, and reject unsafe ACLs. Run `cargo test --locked --features policyStore --lib platform::windows::policyFile::checks` under the ordinary intended account on a local ACL-capable filesystem; do not provision/reuse a production policy directory for fixtures. Runtime results remain pending. POSIX storage tests do not qualify this backend.

macOS pipe administration source gates: `cargo test --locked --features queueControl --test mac-shaping`; helper model tests exercise ordinary child supervision without invoking dnctl. Any actual configure/remove mutates a global caller-reserved ID and requires an operator-provisioned disposable macOS shaping environment with owned PF selectors, exact before/after readback and explicit cleanup. No automatic native mutation script or full PF installation is claimed. Do not treat successful pipe configuration as measured enforcement.

Linux policySecret unit fixtures launch a temporary private dbus-daemon and fake provider; no desktop Secret Service or real key store is contacted. The policy group requires dbus-daemon on Linux for those fixtures. Private-bus success does not qualify a specific installed Secret Service, at-rest encryption, locked-profile behavior or session cleanup.


macOS named Keychain fixture: after signing/provisioning the test executable with the intended access group, explicitly select `nativeExclusiveKeyLifecycle` in tests/keychain.rs with `unifinetKeychainProof=run` and `unifinetKeychainGroup` set. It exclusively creates one unique test item, verifies duplicate refusal/scope/read/delete and performs best-effort own-item cleanup on ordinary unwind. Never use a production key name. It does not qualify process-kill cleanup, locked state or all entitlement failures.

The ordinary system group includes topology subscription/parser checks on Linux; no host route/link mutations are performed. Windows source fixtures register/read/explicitly close native callbacks; macOS ignored fixtures open/read routing sockets. They are source-checked here; execute them later on the respective OS. Native multicast delivery and forced receive overflow require separate disposable-network qualification.

Topology native handoff: Windows `cargo test --locked --features topology --test windows-topology`; macOS compile tests/macos.c against the real SDK, then explicitly run `cargo test --locked --features topology --test macos-topology -- --ignored`. These subscribe/read/close only, without topology mutation. Confirm cancellation acknowledgement on Windows and the header-size/offset guards on macOS. They do not stress forced overflow or validate complete event histories.


## Linux policy recovery integration

`recovery.sh` accepts exactly one absolute path to the already-built firewall test executable, built with `cargo test --locked --offline --features policyStore --test firewall --no-run --message-format=json`. Run `sh tests/native/recovery.sh /absolute/test/executable` as an ordinary account under an independent bounded supervisor. It creates a fresh user/network namespace, enables only its loopback adapter, and executes the single ignored `native::isolatedPolicyRecovery` fixture. It installs temporary namespace-local rules, creates/removes owned private temporary checkpoint directories, and exercises endpoint blocking, transient controller loss, staged recovery and revocation. Requires unshare, ip, nft and libnftables. No sudo, host firewall change, persistent installation, real trusted revision authority or power-loss proof. Do not run the ignored test directly on the host namespace.
