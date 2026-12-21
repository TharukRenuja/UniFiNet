// SPDX-License-Identifier: GPL-2.0-only

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

struct task_struct {
    struct task_struct *group_leader;
    __u64 start_boottime;
} __attribute__((preserve_access_index));

struct executionKey {
    __u64 processStartedNs;
    __u32 processId;
    __u32 reserved;
};

struct {
    __uint(type, BPF_MAP_TYPE_CGROUP_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} executionScope SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, struct executionKey);
    __type(value, __u64);
} executionCounts SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 3);
    __type(key, __u32);
    __type(value, __u32);
} executionFaults SEC(".maps");

#include "executions.h"

SEC("raw_tp/sched_process_exec")
int observeExecution(struct bpf_raw_tracepoint_args *context)
{
    (void)context;
    long inScope = bpf_current_task_under_cgroup(&executionScope, 0);
    if (inScope < 0) {
        executionFault(0);
        return 0;
    }
    if (!inScope)
        return 0;
    struct task_struct *task = (void *)bpf_get_current_task();
    struct task_struct *leader = 0;
    struct executionKey key = {.processId = bpf_get_current_pid_tgid() >> 32};
    if (bpf_core_read(&leader, sizeof(leader), &task->group_leader) || !leader ||
        bpf_core_read(&key.processStartedNs, sizeof(key.processStartedNs), &leader->start_boottime) ||
        !key.processId || !key.processStartedNs) {
        executionFault(1);
        return 0;
    }
    countExecution(&key);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
