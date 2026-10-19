# Linux observation kernel asset

`observe.bpf.c` is the canonical kernel observation source extracted from Aura's own Linux prototype. It is not copied from third-party application sources. The original compiler-required BTF/kernel names remain unchanged. The native kernel license declaration remains Dual BSD/GPL; it does not establish licensing of the whole unifinet project.

Build explicitly with a clang BPF backend and installed Linux/libbpf headers:

```sh
clang -O2 -g -target bpf -Wall -Werror -c native/linux/observe.bpf.c -o /tmp/unifinet-observe.bpf.o
```

This only builds an object; default Cargo builds do not load/attach programs, require root, or install anything. The optional `trafficObserve` feature now compiles/embeds this asset and provides the initial Rust loader and socket-counter adapter. Its privileged runtime proof remains pending. Aura's ignored prototype retains a compatibility include, so its existing collector lifecycle/authorization proofs compile the same canonical source.

The asset provides eight hooks for cgroup traffic counts and synchronous operation-owner evidence, requested peers and observed tuples. Counters measure cgroup skb lengths, not application payload or physical-wire bytes. Owner evidence is not exclusive socket/process lifetime ownership. Fragmented IPv4 and IPv6 extension-header tuples are outside current coverage; native loss/unsupported counters must remain visible. Maps have finite 16384-entry bounds, no production eviction strategy and no complete-event history guarantee.

Future privileged hosts must use trusted protected/embedded assets and authorize their own IPC. Do not accept arbitrary object paths, cgroup paths or caller-supplied identity through an unprivileged request. Attachments require a compatible kernel/BTF, native capabilities and verifier acceptance. Existing Aura native proofs apply to the earlier source behavior; this extraction is compile/instruction checked, not a new privileged runtime proof or production authorization audit.

Socket-less packets (native cookie zero) are excluded from socket totals and increment `missedUpdates[0]`; they cannot collapse into a false shared socket record. That diagnostic counts missed counter observations, rather than necessarily map capacity failures or missing bytes. `counters.h` holds the actual map helper used by the kernel source and by `tests/counters.c` with controlled native-map substitutes; the traffic integration check compiles/runs this nonprivileged fixture. It verifies missing-cookie rejection and insertion/lookup failure handling, not kernel verifier acceptance.
