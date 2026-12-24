# SDK architecture

Unifinet is a library with feature-selected APIs. **Use the public modules below** for integrations. Private platform adapters translate native calls into shared models and preserve provider-specific evidence.

## Public modules

| Public module | Responsibility |
| --- | --- |
| `system` | Read interfaces, routes, counters, processes, sockets, and other OS state |
| `observe` | Read traffic observations, decode packet metadata, and account for samples |
| `control` | Explicit network and policy changes, including configuration and cleanup contracts |
| `protocols` | Client and server transport helpers and optional application protocols |
| `diagnostics` | On-demand network probes and measurements |
| `capabilities` | Discover which operations are compiled for the selected features and OS |

## Native boundaries

**Providers can differ.** Measurement units, scope, process association, availability, and native errors stay visible in shared types. For example, interface counters describe a link, while socket or flow observations describe the source that produced them.

**The host app owns execution.** It chooses polling, workers, storage, permissions, deployment, and approval UI. The SDK exposes the calls and session lifetimes. A compiled capability does not establish that the current user or host can open it.

## Source layout

- `src/` contains public modules and private OS adapters under `src/platform/`.
- `native/` contains native sources used by optional features and test tooling.
- `examples/` and `tests/` contain runnable examples and fixtures.
- `docs/` contains usage, integration, and validation guides.

## Next steps

Start with the [quickstart](quickstart.md), then see the [SDK contract](base.md) and [feature guide](features.md).
