# Linux traffic observation

The `trafficObserve` feature builds and embeds the Linux BPF asset. The caller opens an explicit cgroup-v2 observation scope through the SDK. Loading it requires a compatible kernel, BTF, a BPF-capable Clang toolchain for the build, libbpf, and appropriate native permissions at runtime.

## Measurement basis

The asset records cgroup skb lengths, requested peers, observed flow tuples, and scoped operation evidence. Map capacity is finite. Missing updates and unsupported packet layouts are exposed through diagnostics. Packets without a socket cookie are excluded from socket totals and increment the missed-update diagnostic.

## Consumer API

Use [native traffic observation](../../docs/usage.md#native-traffic-observation-host) for the public SDK calls and [native validation](../../docs/native.md) for ordinary checks and qualification boundaries.
