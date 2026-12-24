# SDK usage reference

**New integration?** Start with the [network monitor quickstart](quickstart.md). This reference describes individual operations, their platform behavior, and the evidence they return.

## Find an operation

| Guide | Topics |
| --- | --- |
| [Interfaces and counters](usage/interfaces.md) | Interface inventory, scoped addresses, topology changes, and traffic rates |
| [Routes and neighbors](usage/routes.md) | Route lookups and selectors, routing rules, next-hop objects, and neighbor caches |
| [DNS and name resolution](usage/dns.md) | OS resolution, configured servers, resolver policy, and explicit DNS transports |
| [Proxy configuration](usage/proxies.md) | Environment variables, desktop settings, and per-URL resolution |
| [Processes and connections](usage/connections.md) | Process lifetimes and images, sockets, TCP statistics, and cached path MTU |
| [Traffic observation](usage/traffic.md) | Linux BPF, Windows ETW, common streams, and accounting |
| [Packet capture and decoding](usage/packets.md) | Native capture and supported metadata formats |
| [Wi-Fi](usage/wifi.md) | Radio state, scans, and connection changes |
| [VPNs and tunnels](usage/vpn-tunnels.md) | VPN sessions and packet devices |
| [Network configuration](usage/configuration.md) | Changes to interfaces, routes, addresses, and DNS settings |
| [Firewall and flow filtering](usage/firewall.md) | Endpoint blocks, shared flow decisions, and macOS filter lifecycle |
| [Queues, shaping, and quotas](usage/shaping.md) | Queue inspection and control, pacing, and traffic budgets |
| [Transports and application protocols](usage/protocols.md) | TCP, UDP, TLS, HTTP, QUIC, WebSocket, mail, MQTT, SSH, and file transfers |
| [Local IPC](usage/ipc.md) | Unix sockets, Windows pipes, peer credentials, and admission checks |
| [Policy and authorization](usage/policy.md) | Policy records, approvals, key custody, and restart recovery |
| [macOS traffic reports](usage/macos-reports.md) | Provider subscriptions, XPC transport, and process evidence |
| [Diagnostics and capability discovery](usage/diagnostics.md) | TCP and ICMP probes, compiled capabilities, and supported operations |

For build options, see [Cargo features](features.md). For native setup and runtime evidence, see [native validation](check.md).

**Running examples for the first time?** Commands that use `--offline` need cached dependencies. Omit that flag when Cargo needs to fetch them.

**Platform availability.** Cargo features expose the APIs. At runtime, availability also depends on the OS and provider, permissions, and any required deployment setup. See the operation's documented scope before enabling it.
