# Integrate Unifinet into a network monitor

Start with **interface totals and connection snapshots**. Add live app traffic when the consumer can provision the native collector and account for its scope and losses.

## 1. Select the features you need

Add Unifinet to the component that reads OS network data. For a local checkout, set the path relative to that component's `Cargo.toml`.

```toml
[dependencies]
unifinet = { path = "/path/to/unifinet", features = ["interfaces", "inventory", "counterInfo", "socketInfo", "processSockets", "routeInfo", "neighborInfo", "systemDns"] }
```

| Monitor view | Cargo features | What the SDK returns |
| --- | --- | --- |
| Interface details | `interfaces`, `inventory` | Addresses and link metadata |
| Upload and download | `counterInfo` | Raw cumulative interface bytes and interval rate estimates |
| Connections | `socketInfo`, `processSockets` | Linux and Windows socket tables, and process-scoped inspection where available |
| Network details | `routeInfo`, `neighborInfo`, `systemDns` | Native route and neighbor snapshots and configured DNS |
| App or flow traffic | `trafficObserve` | Provider-specific observations and loss evidence, subject to native setup |

**For Aura**, the natural integration point is `aura-daemon`. Keep Aura's API, storage, and UI responsible for presentation and history. Run synchronous SDK queries on a blocking worker so native calls can finish independently of the UI or async request loop.

## 2. Read interface counters

From the SDK checkout, run the built-in example as an ordinary user.

```sh
cargo run --locked --features counterInfo --example counters
```

The example reports the native provider, number of interfaces, and whether the snapshot was truncated. The equivalent call from your app is:

```rust
let snapshot = unifinet::system::counters::listInterfaceCounters(
    std::time::Duration::from_secs(3),
    1024,
)?;
```

### Turn cumulative bytes into a rate

1. Keep the previous snapshot and take the next one on the same worker.
2. Call `compareInterfaceCounters(&previous, &current, interfaceIndex, sameCounterEpoch)` after confirming the same machine, namespace, interface lifetime, and counter epoch. **A matching interface index alone does not establish continuity.** Start a fresh baseline when continuity is unknown.
3. Plot `counterChange::available { perSecond, .. }` as bytes per second. Draw a gap for unavailable or decreased counters and for missing rows in truncated snapshots. Keep an available zero as zero.

The rates are estimates based on query completion times. Interface totals and observed per-app bytes have different measurement scopes. See [counter snapshots](usage.md#read-interface-traffic-counters) and [rate calculation](usage.md#compare-interface-counter-samples).

## 3. Expose capabilities by platform

| Workflow | Linux | Windows | macOS |
| --- | --- | --- | --- |
| Interface counters | Native rtnetlink | Native IP Helper | Native routing sysctl |
| Connections | TCP/UDP table with scoped process evidence | TCP/UDP table with native PID evidence | Bounded visible-process scan with access and truncation limits |
| Live app traffic | Scoped cgroup BPF, with native load and cleanup qualification pending | Own ETW session, with native runtime qualification pending | Network Extension reports, with signed deployment qualification pending |

**Treat compiled support, ordinary-user execution, and privileged or signed deployment as separate checks.** Surface native permission errors and partial snapshots in the app. Use [native validation](native.md) for the run commands and [Cargo features](features.md) for optional capture, controls, protocols, and host integration.

## Continue integration

Use the [usage reference](usage.md) for operation-specific contracts, the [architecture guide](architecture.md) for module boundaries, and the [SDK contract](base.md) for compatibility and evidence handling.
