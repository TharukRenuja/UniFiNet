#include <assert.h>
#include <stdint.h>
#include <string.h>
typedef uint64_t __u64;
typedef uint32_t __u32;
#define BPF_NOEXIST 1
struct executionKey { __u64 processStartedNs; __u32 processId, reserved; };
static int executionCounts, executionFaults;
static __u64 count;
static __u32 faults[3];
static int exists, reject, raced, missingFlag;
static void *bpf_map_lookup_elem(void *map, const void *key)
{
    if (map == &executionFaults) {
        __u32 index = *(const __u32 *)key;
        assert(index < 3);
        return missingFlag ? 0 : &faults[index];
    }
    assert(map == &executionCounts);
    const struct executionKey *identity = key;
    assert(identity->processId == 123 && identity->processStartedNs == 456);
    return exists ? &count : 0;
}
static long bpf_map_update_elem(void *map, const void *key, const void *value, __u64 flags)
{
    (void)key;
    assert(map == &executionCounts && flags == BPF_NOEXIST);
    if (reject) return -1;
    exists = 1;
    if (raced) { count = 4; return -1; }
    memcpy(&count, value, sizeof(count));
    return 0;
}
#include "../native/linux/executions.h"
int main(void)
{
    struct executionKey key = {456, 123, 0};
    countExecution(&key);
    assert(exists && count == 1 && !faults[2]);
    countExecution(&key);
    assert(count == 2 && !faults[2]);
    exists = 0; raced = 1;
    countExecution(&key);
    assert(count == 5 && !faults[2]);
    exists = 0; reject = 1;
    countExecution(&key);
    assert(faults[2] == 1);
    exists = 1; count = UINT64_MAX;
    countExecution(&key);
    assert(count == 0 && faults[2] == 1);
    executionFault(0); executionFault(1); executionFault(2);
    assert(faults[0] == 1 && faults[1] == 1 && faults[2] == 1);
    missingFlag = 1;
    executionFault(0);
    assert(faults[0] == 1);
    return 0;
}
