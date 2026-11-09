#include <assert.h>
#include <stdint.h>
typedef uint64_t __u64;
typedef uint32_t __u32;
struct boundRecord { __u64 executions, processStartedNs; __u32 processId, reserved; };
_Static_assert(sizeof(struct boundRecord) == 24, "Native task-storage record width");
static int boundFaults;
static __u32 faults[3];
static void *bpf_map_lookup_elem(void *map, const void *key)
{
    assert(map == &boundFaults);
    __u32 index = *(const __u32 *)key;
    assert(index < 3);
    return &faults[index];
}
#include "../native/linux/bindings.h"
int main(void)
{
    struct boundRecord record = {0};
    assert(!record.executions);
    recordBoundExecution(&record, 123, 456);
    assert(record.executions == 1 && record.processId == 123 && record.processStartedNs == 456);
    recordBoundExecution(&record, 123, 456);
    assert(record.executions == 2 && !faults[1] && !faults[2]);
    recordBoundExecution(&record, 124, 456);
    assert(record.executions == 2 && faults[1] == 1);
    recordBoundExecution(&record, 123, 457);
    assert(record.executions == 2 && faults[1] == 1);
    recordBoundExecution(&record, 0, 456);
    recordBoundExecution(&record, 123, 0);
    assert(record.executions == 2);
    record.reserved = 1;
    recordBoundExecution(&record, 123, 456);
    assert(record.executions == 2 && faults[1] == 1);
    record.reserved = 0;
    record.executions = UINT64_MAX;
    recordBoundExecution(&record, 123, 456);
    assert(!record.executions && faults[2] == 1);
    bindingFault(0); bindingFault(0);
    assert(faults[0] == 1 && faults[1] == 1 && faults[2] == 1);
    return 0;
}
