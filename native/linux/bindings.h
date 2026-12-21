// SPDX-License-Identifier: GPL-2.0-only

#pragma once

static __always_inline void bindingFault(__u32 index)
{
    __u32 *flag = bpf_map_lookup_elem(&boundFaults, &index);
    if (flag)
        __sync_fetch_and_or(flag, 1);
}

static __always_inline void recordBoundExecution(struct boundRecord *record, __u32 pid, __u64 started)
{
    if (!pid || !started || record->reserved) {
        bindingFault(1);
        return;
    }
    if (!record->executions) {
        record->processStartedNs = started;
        record->processId = pid;
    } else if (record->processStartedNs != started || record->processId != pid) {
        bindingFault(1);
        return;
    }
    if (__sync_fetch_and_add(&record->executions, 1) == ~(__u64)0)
        bindingFault(2);
}
