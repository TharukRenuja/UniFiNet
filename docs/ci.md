# Continuous verification

## Hosted matrix

The local .github/workflows/verify.yml prepares six native GitHub-hosted jobs: ubuntu-24.04/x64, ubuntu-24.04-arm/ARM64, windows-2025/x64, windows-11-arm/ARM64, macos-15-intel/x64 and macos-15/Apple Silicon. Jobs require their native Rust host to match the explicit Cargo target; they cannot count a cross-build as native execution. Rust1.97.1 and Python3.13 are selected explicitly. ARM runner availability and billing depend on the repository/account; unavailable jobs are not successful skips.

Checkout v6, setup-python v7 and upload-artifact v6 are pinned to reviewed full commit SHAs whose official action metadata specifies Node24. No Node20 action, floating third-party toolchain action, repository secret or publish step is used. The token has contents:read and checkout credentials are not persisted. Pull requests use the normal pull_request event, never pull_request_target. New runs cancel obsolete runs of the same ref; at most2 matrix jobs run concurrently.

Each job fetches Cargo.lock dependencies, checks the verification planners, runs strict default-feature Clippy, compiles all features/targets, then executes the existing selected non-ignored core/system/routing/diagnostics/protocol/policy/VPN/packet groups. macOS also uses the existing unsigned SDK/parser/setup gates; Linux/macOS run capture parser tests. Cargo is locked/offline after fetch. Native mutation/driver/signed-deployment fixtures remain separate; Windows capture runtime needs an independently supplied SDK/driver and is not run here.

## What runs

The hosted CI entry point is `python -I tests/ci.py --target <native-rust-host>`. This is distinct from the personal-machine `tests/native/verify.py`: hosted Windows may run with administrative privileges, so CI deliberately records that its execution context is not ordinary-user qualification. It excludes the ordinary-user Windows IPC admission gate. It never selects ignored mutation tests. The console ends with a per-command summary, including failures that occurred before later passing tests. Its structured reports record the command list, native target, toolchain/OS/architecture, commit, results, test counts and remaining qualification gaps.

Only `reports/ci-report.json` is uploaded per job, for 7 days; private research, local reports, raw packet data, keys and AGENTS.md are not uploaded. Logs remain normal GitHub job logs and failing tests may print their synthetic fixtures or runner metadata. A green job proves only the recorded compilation and selected tests. It does not prove firewall/driver/BPF behavior, signed providers, full protocol/provider coverage or production readiness. The workflow runs strict default-feature Clippy. All-feature Clippy and formatting checks have separate local evidence and are outside this hosted workflow.

## When it runs

The workflow starts on pushes to main, pull requests or manual dispatch. Preparing/committing changes locally does not execute GitHub Actions. Pushing requires the project owner's approval. Read [native validation](native.md) before manual native tests.

Sources: [GitHub runner labels](https://docs.github.com/en/actions/reference/runners/github-hosted-runners), [checkout](https://github.com/actions/checkout), [setup-python](https://github.com/actions/setup-python), [upload-artifact](https://github.com/actions/upload-artifact).

## Build details and evidence

Linux trafficObserve builds explicitly target BPF ISA v3 (`-mcpu=v3`) for the collector atomic operations. Compiler-default instruction levels are insufficient on Ubuntu Clang. Compilation does not qualify kernel verifier acceptance; unsupported kernels retain a native load failure. See [kernel Clang notes](https://docs.kernel.org/bpf/clang-notes.html#atomic-operations).

Every native matrix target runs isolated library compilation for each Cargo feature using `tests/feature-check.py --target <native-triple>`, alongside the combined build. Failures retain feature names and produce a nonzero result. These source checks do not execute native networking APIs. Run 41985313427 passed all six targets at checkpoint faec333; later local commits need their own verification and are not covered by that run.
