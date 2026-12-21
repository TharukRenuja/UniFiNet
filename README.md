# Unifinet

Unifinet is an SDK for network monitoring, diagnostics, and network management on Linux, Windows, and macOS. The crate is currently unpublished.

[Quickstart](docs/quickstart.md) · [Usage reference](docs/usage.md) · [Cargo features](docs/features.md) · [SDK contracts](docs/base.md) · [Architecture](docs/architecture.md) · [Native validation](docs/native.md)

## Add to your application

Add Unifinet directly from GitHub in your application's `Cargo.toml`.

```toml
[dependencies]
unifinet = { git = "https://github.com/TharukRenuja/UniFiNet.git", rev = "4f3a752a74f020a5d39a6cefdf522c637ed29cbc" }
```

**GitHub access is required while the repository is private.** Configure [Cargo Git authentication](https://doc.rust-lang.org/cargo/appendix/git-authentication.html) for your account or CI. This example pins an available commit. Add the [Cargo features](docs/features.md) your application needs and commit your application's `Cargo.lock` for reproducible builds.

## Status

[![Roadmap coverage: 77.5%](https://img.shields.io/badge/roadmap_coverage-77.5%25-167d69)](#reading-the-map) [![Checklist: 181 of 233](https://img.shields.io/badge/checklist-181%20of%20233-167d69)](#reading-the-map) [![Verify on main](https://github.com/TharukRenuja/UniFiNet/actions/workflows/verify.yml/badge.svg?branch=main)](https://github.com/TharukRenuja/UniFiNet/actions/workflows/verify.yml?query=branch%3Amain)

[![Roadmap progress map for networking, protocols, policy and validation](docs/progress.svg)](#reading-the-map)

### Reading the map

At the November 9, 2026 checkpoint, **181 of 233** roadmap items were checked. The **77.5%** figure averages coverage across 12 equally weighted categories. Checked items record documented implementation or handoff milestones. The Verify badge tracks GitHub Actions on remote `main`. See the [CI guide](docs/ci.md) for the recorded six-target checkpoint and its verification scope. Native runtime qualification varies by feature, platform, and execution environment.

## SDK capabilities

Applications can include the full set of SDK capabilities that fit their target and deployment. Cargo features select the APIs at build time. At runtime, show compiled capabilities with their actual native availability, including permission failures and incomplete data.

| Area | Available APIs |
| --- | --- |
| Network state | Interfaces, addresses, counters, routes, neighbors, DNS, proxies, processes and sockets |
| Traffic observation | Native flow sources, accounting, optional packet capture and packet metadata |
| Network control | Interface, address, route and DNS changes, firewall and policy helpers, shaping and quotas |
| Connectivity | Wi-Fi and VPN inventory and selected controls, tunnel devices |
| Protocols | TCP, UDP, TLS, QUIC, HTTP, HTTP/3, WebSocket, DNS transports, MQTT, SMTP, IMAP, SSH, SFTP and FTPS |
| Host integration | Local IPC, authorization evidence, policy storage and platform credential providers |
| Diagnostics | Reachability probes, local discovery and path measurements |

See the [feature guide](docs/features.md) for Cargo combinations and the [usage guide](docs/usage.md) for operation scope. Capture, traffic collectors, control APIs and signed providers have platform-specific prerequisites. Applications choose when to activate them and supply the permissions, approval flows and deployment setup they require.

## Shipping with Unifinet

1. Pin the SDK revision in the consumer workspace. Use a path dependency during local integration. Select shared and target-specific Cargo features in the consumer's manifest.
2. Build the consumer for each release target with its actual feature set and native build dependencies. Run the app as an ordinary user and verify every workflow it exposes by default.
3. Qualify optional privileged workflows in their native environments. Package or document prerequisites for capture, drivers and signed providers as appropriate. Show a setup or preview state until the installed app can use the feature.

The SDK's all-feature build checks that the feature set compiles together. The consumer's release checks establish what users can actually run. A public SDK release also needs a licensing decision and release validation.

## Network monitor status

| What the app shows | Linux | Windows | macOS |
| --- | --- | --- | --- |
| Interfaces, IP addresses, and link details | Native adapters | Native adapters | Native adapters |
| Current upload and download by interface | Counter snapshots and rate estimates | Counter snapshots and rate estimates | Counter snapshots and rate estimates |
| Routes, neighbors, and configured DNS | Native snapshots | Native snapshots | Native snapshots |
| TCP and UDP endpoints | System socket tables | System socket tables | Bounded scan of visible processes |
| Connections associated with a process | Scoped socket evidence | Native PID evidence | Per-process socket inspection, subject to visibility |
| Live traffic by app or flow | Scoped cgroup BPF; live qualification pending | ETW source; native qualification pending | Network Extension reports; signed qualification pending |

Native adapter entries describe the available SDK APIs. The [native validation guide](docs/native.md) records execution gates and platform prerequisites. The interface graph uses successive counter samples with confirmed continuity. Socket snapshots report endpoints and available process evidence. The app owns polling, graph history, process labels, retention, and how it displays unavailable data.

**Integrating a monitor?** Follow the [quickstart](docs/quickstart.md) for a feature list, an ordinary-user counter example, and platform setup.
