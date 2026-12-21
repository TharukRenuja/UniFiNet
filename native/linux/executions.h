// SPDX-License-Identifier: GPL-2.0-only

#pragma once

static __always_inline void executionFault(__u32 index)
{
    __u32 *flag = bpf_map_lookup_elem(&executionFaults, &index);
    if (flag)
        __sync_fetch_and_or(flag, 1);
}

static __always_inline void countExecution(const struct executionKey *key)
{
    __u64 *count = bpf_map_lookup_elem(&executionCounts, key);
    if (!count) {
        __u64 initial = 1;
        if (!bpf_map_update_elem(&executionCounts, key, &initial, BPF_NOEXIST))
            return;
        count = bpf_map_lookup_elem(&executionCounts, key);
    }
    if (!count || __sync_fetch_and_add(count, 1) == ~(__u64)0)
        executionFault(2);
}
