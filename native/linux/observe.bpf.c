#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

// Minimal native kernel type projections; native member names must match BTF.
struct atomic64Projection { long long counter; } __attribute__((preserve_access_index));
struct sock_common { struct atomic64Projection skc_cookie; } __attribute__((preserve_access_index));
struct sock { struct sock_common __sk_common; } __attribute__((preserve_access_index));
struct socket { struct sock *sk; } __attribute__((preserve_access_index));
struct task_struct {
    struct task_struct *group_leader;
    __u64 start_boottime;
} __attribute__((preserve_access_index));
struct msghdr;

struct ownerEvidence {
    __u64 processStartedNs;
    __u32 ownerPid;
    __u32 shared;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64);
    __type(value, struct ownerEvidence);
} socketOwners SEC(".maps");

struct socketCounters {
    __u64 sentBytes;
    __u64 receivedBytes;
    __u32 ownerPid;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64);
    __type(value, struct socketCounters);
} socketCounts SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} missedUpdates SEC(".maps");

static __always_inline struct socketCounters *getCounters(__u64 socketCookie)
{
    struct socketCounters *counters = bpf_map_lookup_elem(&socketCounts, &socketCookie);
    if (!counters) {
        struct socketCounters initial = {};
        bpf_map_update_elem(&socketCounts, &socketCookie, &initial, BPF_NOEXIST);
        counters = bpf_map_lookup_elem(&socketCounts, &socketCookie);
    }
    if (!counters) {
        __u32 zero = 0;
        __u64 *missedCount = bpf_map_lookup_elem(&missedUpdates, &zero);
        if (missedCount)
            __sync_fetch_and_add(missedCount, 1);
    }
    return counters;
}

// Requested destinations are independent of socket counters: one UDP socket may have many peers.
struct destinationKey {
    __u64 socketCookie;
    __u32 address[4];
    __u32 family;
    __u32 protocol;
    __u32 port;
    __u32 operation;
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, struct destinationKey);
    __type(value, __u64);
} requestedPeers SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} missedPeers SEC(".maps");

static __always_inline void recordPeer(struct bpf_sock_addr *context, __u32 operation, __u32 family)
{
    struct destinationKey key = {
        .socketCookie = bpf_get_socket_cookie(context),
        .family = family,
        .protocol = context->protocol,
        .port = context->user_port,
        .operation = operation,
    };
    if (!key.socketCookie)
        return;
    if (family == 2)
        key.address[0] = context->user_ip4;
    else if (family == 10) {
        // Volatile reads prevent clang merging these into verifier-invalid 8-byte context loads.
        volatile struct bpf_sock_addr *addressContext = context;
        key.address[0] = addressContext->user_ip6[0];
        key.address[1] = addressContext->user_ip6[1];
        key.address[2] = addressContext->user_ip6[2];
        key.address[3] = addressContext->user_ip6[3];
    }
    else
        return;
    __u64 initial = 0;
    __u64 *count = bpf_map_lookup_elem(&requestedPeers, &key);
    if (!count) {
        bpf_map_update_elem(&requestedPeers, &key, &initial, BPF_NOEXIST);
        count = bpf_map_lookup_elem(&requestedPeers, &key);
    }
    if (count)
        __sync_fetch_and_add(count, 1);
    else {
        __u32 zero = 0;
        __u64 *loss = bpf_map_lookup_elem(&missedPeers, &zero);
        if (loss)
            __sync_fetch_and_add(loss, 1);
    }
}

static __always_inline int recordOwner(struct bpf_sock_addr *context)
{
    __u64 socketCookie = bpf_get_socket_cookie(context);
    if (socketCookie) {
        struct socketCounters *counters = getCounters(socketCookie);
        if (counters) {
            __u32 ownerPid = bpf_get_current_pid_tgid() >> 32;
            __u32 previousPid = __sync_val_compare_and_swap(&counters->ownerPid, 0, ownerPid);
            // ponytail: flag observed multi-process use; full lifetime ownership needs tracing.
            if (previousPid && previousPid != ownerPid)
                __sync_lock_test_and_set(&counters->ownerPid, 0xffffffff);
        }
    }
    return 1;
}

SEC("cgroup/connect4") int connectIpv4(struct bpf_sock_addr *context) { recordPeer(context, 1, 2); return recordOwner(context); }
SEC("cgroup/connect6") int connectIpv6(struct bpf_sock_addr *context) { recordPeer(context, 1, 10); return recordOwner(context); }
SEC("cgroup/sendmsg4") int sendIpv4(struct bpf_sock_addr *context) { recordPeer(context, 2, 2); return recordOwner(context); }
SEC("cgroup/sendmsg6") int sendIpv6(struct bpf_sock_addr *context) { recordPeer(context, 2, 10); return recordOwner(context); }

static __always_inline int recordLifetime(struct sock *socketPointer, int operationResult)
{
    if (operationResult < 0)
        return 0;
    __u64 socketCookie = BPF_CORE_READ(socketPointer, __sk_common.skc_cookie.counter);
    if (!socketCookie)
        return 0;
    // Tracing is global, but only retain sockets already observed in our cgroup scope.
    struct socketCounters *counters = bpf_map_lookup_elem(&socketCounts, &socketCookie);
    if (!counters)
        return 0;
    struct task_struct *task = (void *)bpf_get_current_task_btf();
    struct ownerEvidence evidence = {
        .processStartedNs = BPF_CORE_READ(task, group_leader, start_boottime),
        .ownerPid = bpf_get_current_pid_tgid() >> 32,
    };
    if (!evidence.processStartedNs)
        return 0;
    struct ownerEvidence *existing = bpf_map_lookup_elem(&socketOwners, &socketCookie);
    if (!existing) {
        bpf_map_update_elem(&socketOwners, &socketCookie, &evidence, BPF_NOEXIST);
        existing = bpf_map_lookup_elem(&socketOwners, &socketCookie);
    }
    if (!existing) {
        __u32 ownerLossKey = 1;
        __u64 *missedCount = bpf_map_lookup_elem(&missedUpdates, &ownerLossKey);
        if (missedCount)
            __sync_fetch_and_add(missedCount, 1);
        return 0;
    }
    if (existing->ownerPid != evidence.ownerPid || existing->processStartedNs != evidence.processStartedNs)
        __sync_lock_test_and_set(&existing->shared, 1);
    return 0;
}

SEC("tp_btf/sock_send_length")
int BPF_PROG(observeSend, struct sock *socketPointer, int operationResult, int flags)
{
    (void)flags;
    return recordLifetime(socketPointer, operationResult);
}

SEC("fexit/sock_recvmsg")
int BPF_PROG(observeReceive, struct socket *socketPointer, struct msghdr *message, int flags, int operationResult)
{
    (void)message;
    (void)flags;
    return recordLifetime(BPF_CORE_READ(socketPointer, sk), operationResult);
}

// Packet tuples partition counters by peer; unsupported headers retain socket-only accounting.
struct observedTuple {
    __u64 socketCookie;
    __u32 localAddress[4];
    __u32 remoteAddress[4];
    __u32 family;
    __u32 protocol;
    __u16 localPort;
    __u16 remotePort;
    __u32 padding;
};
struct tupleCounts { __u64 sentBytes; __u64 receivedBytes; };
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, struct observedTuple);
    __type(value, struct tupleCounts);
} observedTuples SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} tupleLoss SEC(".maps");

static __always_inline void recordTuple(struct __sk_buff *context, __u64 cookie, int outbound)
{
    struct observedTuple key = { .socketCookie = cookie };
    __u8 header[40] = {};
    __u16 ports[2] = {};
    __u32 offset;
    __u32 lossKey = 0;
    if (!cookie || bpf_skb_load_bytes(context, 0, header, 1))
        goto unavailable;
    if ((header[0] >> 4) == 4) {
        if (bpf_skb_load_bytes(context, 0, header, 20))
            goto unavailable;
        offset = (header[0] & 15) * 4;
        // Any IPv4 fragmentation is outside this first proof.
        if (offset < 20 || (header[6] & 0x3f) || header[7])
            goto unavailable;
        key.family = 2;
        key.protocol = header[9];
        if (outbound) {
            __builtin_memcpy(key.localAddress, header + 12, 4);
            __builtin_memcpy(key.remoteAddress, header + 16, 4);
        } else {
            __builtin_memcpy(key.localAddress, header + 16, 4);
            __builtin_memcpy(key.remoteAddress, header + 12, 4);
        }
    } else if ((header[0] >> 4) == 6) {
        if (bpf_skb_load_bytes(context, 0, header, 40))
            goto unavailable;
        key.family = 10;
        key.protocol = header[6];
        offset = 40;
        // Extension headers are explicitly unsupported rather than guessed past.
        if (outbound) {
            __builtin_memcpy(key.localAddress, header + 8, 16);
            __builtin_memcpy(key.remoteAddress, header + 24, 16);
        } else {
            __builtin_memcpy(key.localAddress, header + 24, 16);
            __builtin_memcpy(key.remoteAddress, header + 8, 16);
        }
    } else
        goto unavailable;
    if ((key.protocol != 6 && key.protocol != 17) ||
        bpf_skb_load_bytes(context, offset, ports, sizeof(ports)))
        goto unavailable;
    key.localPort = ports[outbound ? 0 : 1];
    key.remotePort = ports[outbound ? 1 : 0];
    struct tupleCounts initial = {};
    struct tupleCounts *counts = bpf_map_lookup_elem(&observedTuples, &key);
    if (!counts) {
        bpf_map_update_elem(&observedTuples, &key, &initial, BPF_NOEXIST);
        counts = bpf_map_lookup_elem(&observedTuples, &key);
    }
    if (!counts) {
        lossKey = 1;
        goto unavailable;
    }
    if (outbound)
        __sync_fetch_and_add(&counts->sentBytes, context->len);
    else
        __sync_fetch_and_add(&counts->receivedBytes, context->len);
    return;
unavailable:
    ;
    __u64 *loss = bpf_map_lookup_elem(&tupleLoss, &lossKey);
    if (loss)
        __sync_fetch_and_add(loss, 1);
}

SEC("cgroup_skb/egress")
int countSent(struct __sk_buff *context)
{
    __u64 socketCookie = bpf_get_socket_cookie(context);
    recordTuple(context, socketCookie, 1);
    struct socketCounters *counters = getCounters(socketCookie);
    if (counters)
        __sync_fetch_and_add(&counters->sentBytes, context->len);
    return 1;
}

SEC("cgroup_skb/ingress")
int countReceived(struct __sk_buff *context)
{
    __u64 socketCookie = bpf_get_socket_cookie(context);
    recordTuple(context, socketCookie, 0);
    struct socketCounters *counters = getCounters(socketCookie);
    if (counters)
        __sync_fetch_and_add(&counters->receivedBytes, context->len);
    return 1;
}

char licenseText[] SEC("license") = "Dual BSD/GPL";
