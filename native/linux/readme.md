# Linux traffic observation

## Build and load requirements

The `trafficObserve` feature builds and embeds the Linux BPF asset. The caller opens an explicit cgroup-v2 observation scope through the SDK. Loading it requires a compatible kernel, BTF, a BPF-capable Clang toolchain for the build, libbpf, and appropriate native permissions at runtime.

## Measurement basis

The asset records cgroup skb lengths, requested peers, observed flow tuples, and scoped operation evidence. Map capacity is finite. Missing updates and unsupported packet layouts are exposed through diagnostics. Packets without a socket cookie are excluded from socket totals and increment the missed-update diagnostic.

## Consumer API

Use [native traffic observation](../../docs/usage/traffic.md#native-traffic-observation-host) for the public SDK calls and [native validation](../../docs/check.md) for ordinary checks and qualification boundaries.

## Licenses

| Files | Source license |
| --- | --- |
| `observe.bpf.c`, `counters.h`, `ipv6.h` | [BSD-2-Clause](../../LICENSES/BSD-2-Clause.txt) or [GPL-2.0-only](../../LICENSES/GPL-2.0-only.txt) |
| `executions.bpf.c`, `executions.h`, `bindings.bpf.c`, `bindings.h` | [GPL-2.0-only](../../LICENSES/GPL-2.0-only.txt) |

The SPDX identifiers mark the source licenses. The programs also supply `GPL` or `Dual BSD/GPL` to the loader for the kernel's compatibility checks. See [Linux BPF licensing](https://www.kernel.org/doc/html/latest/bpf/bpf_licensing.html) for the loader rules.
