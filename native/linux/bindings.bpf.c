// SPDX-License-Identifier: GPL-2.0-only

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

struct task_struct {
    __u64 start_boottime;
} __attribute__((preserve_access_index));
struct boundRecord {
    __u64 executions;
    __u64 processStartedNs;
    __u32 processId;
    __u32 reserved;
};
struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct boundRecord);
} boundExecution SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_CGROUP_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} boundScope SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 3);
    __type(key, __u32);
    __type(value, __u32);
} boundFaults SEC(".maps");

#include "bindings.h"

SEC("raw_tp/sched_process_exec")
int observeBoundExec(struct bpf_raw_tracepoint_args *context)
{
    (void)context;
    struct task_struct *task = bpf_get_current_task_btf();
    // Only the host-inserted pidfd cell is observed; never create storage for unrelated tasks.
    struct boundRecord *record = bpf_task_storage_get(&boundExecution, task, 0, 0);
    if (!record)
        return 0;
    if (bpf_current_task_under_cgroup(&boundScope, 0) != 1) {
        bindingFault(0);
        return 0;
    }
    __u64 started = 0;
    if (bpf_core_read(&started, sizeof(started), &task->start_boottime)) {
        bindingFault(1);
        return 0;
    }
    recordBoundExecution(record, bpf_get_current_pid_tgid() >> 32, started);
    return 0;
}
char LICENSE[] SEC("license") = "GPL";
