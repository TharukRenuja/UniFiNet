// Executes the actual kernel counter helper against controlled native-map failures.
#include <assert.h>
#include <stdint.h>
#include <string.h>
typedef uint64_t __u64;
typedef uint32_t __u32;
#define BPF_NOEXIST 1
struct socketCounters { __u64 sentBytes; __u64 receivedBytes; __u32 ownerPid; };
static int socketCounts, missedUpdates;
static struct socketCounters stored;
static __u64 missed, lastCookie;
static unsigned lookups, updates;
static int exists, denyUpdate, missingLoss;
static void *bpf_map_lookup_elem(void *map, const void *key)
{
    if (map == &missedUpdates) {
        assert(*(const __u32 *)key == 0);
        return missingLoss ? 0 : &missed;
    }
    assert(map == &socketCounts);
    lastCookie = *(const __u64 *)key;
    lookups++;
    return exists ? &stored : 0;
}
static long bpf_map_update_elem(void *map, const void *key, const void *value, __u64 flags)
{
    assert(map == &socketCounts);
    assert(*(const __u64 *)key != 0);
    assert(flags == BPF_NOEXIST);
    updates++;
    if (denyUpdate) return -1;
    memcpy(&stored, value, sizeof(stored));
    exists = 1;
    return 0;
}
#include "../native/linux/counters.h"
int main(void)
{
    assert(getCounters(0) == 0);
    assert(missed == 1 && lookups == 0 && updates == 0);
    assert(getCounters(7) == &stored);
    assert(lastCookie == 7 && updates == 1 && missed == 1);
    stored.sentBytes = 42;
    assert(getCounters(7)->sentBytes == 42);
    assert(updates == 1 && missed == 1);
    exists = 0;
    denyUpdate = 1;
    assert(getCounters(8) == 0);
    assert(missed == 2 && lastCookie == 8);
    missingLoss = 1;
    assert(getCounters(0) == 0);
    assert(missed == 2);
    return 0;
}
