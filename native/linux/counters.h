// SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0-only

#pragma once

static __always_inline struct socketCounters *getCounters(__u64 socketCookie)
{
    struct socketCounters *counters = 0;
    if (!socketCookie)
        goto unavailable;
    counters = bpf_map_lookup_elem(&socketCounts, &socketCookie);
    if (!counters) {
        struct socketCounters initial = {};
        bpf_map_update_elem(&socketCounts, &socketCookie, &initial, BPF_NOEXIST);
        counters = bpf_map_lookup_elem(&socketCounts, &socketCookie);
    }
    if (!counters) {
unavailable:
        ;
        __u32 zero = 0;
        __u64 *missedCount = bpf_map_lookup_elem(&missedUpdates, &zero);
        if (missedCount)
            __sync_fetch_and_add(missedCount, 1);
    }
    return counters;
}

