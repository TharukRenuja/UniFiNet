# Check a machine

Run from the SDK checkout with its tests, fixtures, and lockfile. Use an ordinary account with the tools listed in [native validation](native.md#prerequisites).

## Run the suite

Windows PowerShell:

```powershell
py -3 -I tests/native/verify.py --suite --run
```

Linux or macOS:

```sh
python3 -I tests/native/verify.py --suite --run
```

The first build can download locked dependencies. Add --offline only after caching them. Without --run/--build, --suite prints its plan and executes/writes nothing. --suite --build compiles checks without executing them; it omits the macOS SDK execution group. --group system --run selects only that existing group instead of the suite.

The suite runs core, system, routing, diagnostics, protocol, policy, VPN and portable packet-worker checks. macOS additionally runs the existing SDK fixtures, not a signed extension. Windows additionally runs the existing ordinary current-user pipe/token fixture; offline mode explicitly leaves that IPC gate pending because its PowerShell script has no offline option. Local socket/process, protocol loopback and private-bus fixtures can execute; system tests read real native metadata. This is a selected test set, not every API or native provider.

## Read the local summary

The last console line names a unique JSON file under ignored reports/. An optional --report reports/my-check.json chooses a NEW filename; existing evidence is never overwritten. The report records OS/architecture, available toolchain versions, Git commit/dirty state, command exit codes and observed Rust passed/failed/ignored counts. Raw test/endpoint/error output stays on the console and is not copied into the report. Counts can include the same test in multiple groups; they are not unique feature completion counts. Keep the generated report local. Native errors printed on the console can contain local metadata.

- **passed.** All selected commands exited successfully; only the recorded selection ran.
- **built.** Compilation only, not runtime verification.
- **Incomplete or failed.** Failed, interrupted, unresolved, or still-running reports need inspection. Missing counts or invalid JSON also require inspection. A command without a Rust summary has unknown Rust test counts, even if its SDK/script command succeeded.
- **Pending** lists deliberately unexecuted qualification. Ignored/feature-conditional tests never become proven by a green suite.

Groups continue after an ordinary command failure so one report can capture other outcomes. Missing tools are failures. There is no hard whole-suite timeout or process-tree/crash-cleanup guarantee; use an independent supervisor for hung native calls, and inspect remaining child processes after interruption. A power interruption can leave partial/invalid report JSON: preserve it as incomplete evidence and rerun to a new filename. POSIX reports request mode0600; Windows ACL privacy is not established by Python mode bits. Cargo configuration/runners can override targets, so this does not independently attest the target or a clean build.

The suite excludes elevated BPF/ETW/capture/driver/firewall/shaping/tunnel tests, real VPN/Wi-Fi changes, signed NetworkExtensions or crash supervision. Those need their separate explicit disposable-environment gates described in [native validation](native.md). Do not run all ignored tests or scripts to make a report look complete. Capture/libpcap, signed hosts, native services, routing changes and production security/recovery remain separate. The ICMP echo size fixture is also opt-in and loopback-only; ordinary diagnostics validates inputs without sending ICMP.
