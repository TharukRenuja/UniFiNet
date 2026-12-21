# Continuous verification

## Hosted matrix

The [Verify workflow](../.github/workflows/verify.yml) runs on six GitHub-hosted targets. Each job requires the native Rust host to match its Cargo target. The workflow selects Rust 1.97.1 and Python 3.13.

| Operating system | Architectures |
| --- | --- |
| Ubuntu | x64 and ARM64 |
| Windows | x64 and ARM64 |
| macOS | Intel and Apple Silicon |

Checkout v6 and setup-python v7 are pinned to reviewed full commit SHAs whose official action metadata specifies Node 24. No Node 20 action, floating third-party toolchain action, repository secret or publish step is used. The token has contents:read and checkout credentials are not persisted. Pull requests use the normal pull_request event, never pull_request_target. New runs cancel obsolete runs of the same ref; at most two matrix jobs run concurrently.

Each job fetches Cargo.lock dependencies, checks the verification planners, runs strict default-feature Clippy, compiles all features/targets, then executes the existing selected non-ignored core/system/routing/diagnostics/protocol/policy/VPN/packet groups. macOS also uses the existing unsigned SDK/parser/setup gates; Linux/macOS run capture parser tests. Cargo is locked/offline after fetch. Native mutation/driver/signed-deployment fixtures remain separate; Windows capture runtime needs an independently supplied SDK/driver and is not run here.

## What runs

The hosted CI entry point is `python -I tests/ci.py --target <native-rust-host>`. This is distinct from the personal-machine `tests/native/verify.py`: hosted Windows may run with administrative privileges, so CI deliberately records that its execution context is not ordinary-user qualification. It excludes the ordinary-user Windows IPC admission gate. It never selects ignored mutation tests. The console ends with a per-command summary, including failures that occurred before later passing tests. Its structured reports record the command list, native target, toolchain/OS/architecture, commit, results, test counts and remaining qualification gaps.

**Read the job log for results.** The runner writes its structured summary into an ignored path on the runner. The workflow publishes no report artifacts. A green job covers the selected tests and builds. Privileged, driver, and signed-provider qualification runs separately.

## When it runs

The workflow starts on pushes to main, pull requests or manual dispatch. The README badge reflects the Verify workflow on remote `main`. Read [native validation](native.md) before manual native tests.

Sources: [GitHub runner labels](https://docs.github.com/en/actions/reference/runners/github-hosted-runners), [checkout](https://github.com/actions/checkout), [setup-python](https://github.com/actions/setup-python).

## Build details and evidence

Linux trafficObserve builds explicitly target BPF ISA v3 (`-mcpu=v3`) for the collector atomic operations. Compiler-default instruction levels are insufficient on Ubuntu Clang. Compilation does not qualify kernel verifier acceptance; unsupported kernels retain a native load failure. See [kernel Clang notes](https://docs.kernel.org/bpf/clang-notes.html#atomic-operations).

Every native matrix target runs isolated library compilation for each Cargo feature using `tests/feature-check.py --target <native-triple>`, alongside the combined build. Failures retain feature names and produce a nonzero result. These source checks do not execute native networking APIs.
