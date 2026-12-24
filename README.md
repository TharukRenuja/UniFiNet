# Unifinet

Unifinet is an unified SDK for network monitoring, diagnostics, and network management on Linux, Windows, and macOS.

- [Quickstart](docs/quickstart.md)
- [Usage reference](docs/usage.md)
- [Cargo features](docs/features.md)
- [SDK contracts](docs/base.md)
- [Architecture](docs/architecture.md)
- [Native validation](docs/check.md)

## Add to your application

Add Unifinet directly from GitHub in your application's `Cargo.toml`.

```toml
[dependencies]
unifinet = { git = "https://github.com/TharukRenuja/UniFiNet.git", rev = "1e080e0a4d8528cb3eab6ec4cc89fd7e8ee0045a" }
```

## Status

[![Roadmap coverage: 77.5%](https://img.shields.io/badge/roadmap_coverage-77.5%25-167d69)](#reading-the-map) [![Checklist: 181 of 233](https://img.shields.io/badge/checklist-181%20of%20233-167d69)](#reading-the-map) [![Verify on main](https://github.com/TharukRenuja/UniFiNet/actions/workflows/verify.yml/badge.svg?branch=main)](https://github.com/TharukRenuja/UniFiNet/actions/workflows/verify.yml?query=branch%3Amain)

[![Roadmap progress map for networking, protocols, policy and validation](assets/progress.svg)](#reading-the-map)

### Reading the map

At the November 9, 2026 checkpoint, **181 of 233** roadmap items were checked. The **77.5%** figure gives each of the 12 categories equal weight. The Verify badge links to the latest GitHub Actions runs on `main`.

## SDK capabilities

Choose the Cargo features your application needs. At runtime, report which operations the OS allows and show any permission errors or incomplete results.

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

## Network monitor status

| What the app shows | Linux | Windows | macOS |
| --- | --- | --- | --- |
| Interfaces, IP addresses, and link details | Native adapters | Native adapters | Native adapters |
| Current upload and download by interface | Counter snapshots and rate estimates | Counter snapshots and rate estimates | Counter snapshots and rate estimates |
| Routes, neighbors, and configured DNS | Native snapshots | Native snapshots | Native snapshots |
| TCP and UDP endpoints | System socket tables | System socket tables | Bounded scan of visible processes |
| Connections associated with a process | Scoped socket evidence | Native PID evidence | Per-process socket inspection, subject to visibility |
| Live traffic by app or flow | Scoped cgroup BPF; live qualification pending | ETW source; native qualification pending | Network Extension reports; signed qualification pending |

Use successive counter samples from the same counter epoch to plot interface rates. Socket snapshots provide endpoints and any available process evidence. Your app handles polling, history, process labels, and unavailable data. See [native validation](docs/check.md) for platform prerequisites and test coverage.

**Integrating a monitor?** Follow the [quickstart](docs/quickstart.md) for a feature list, an ordinary-user counter example, and platform setup.

## Shipping with Unifinet

1. **Pin your dependency.** Use a Git revision for release builds or a path dependency during local development.
2. **Test the installed app on each target.** Use its release feature set, native dependencies, and ordinary-user permissions.
3. **Verify optional workflows in their native environments.** Document any drivers, permissions, or signed providers users need. Show a setup or preview state until those features are usable.

## License

Unifinet uses the [MIT License](LICENSE). The [Linux BPF files](native/linux/readme.md#licenses) have their own licenses. See [third-party notices](THIRD-PARTY-NOTICES.md) for the projects we build on.
