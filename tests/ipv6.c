// Exercise the exact kernel helper with bounded native-byte-load substitution.
#include <assert.h>
#include <stdint.h>
#include <string.h>
typedef uint8_t __u8;
typedef uint32_t __u32;
struct __sk_buff { __u32 len; const __u8 *data; };
static unsigned loads;
static long bpf_skb_load_bytes(struct __sk_buff *context, __u32 offset, void *output, __u32 length)
{
    loads++;
    if (offset > context->len || length > context->len - offset)
        return -1;
    memcpy(output, context->data + offset, length);
    return 0;
}
#include "../native/linux/ipv6.h"
static __u8 packet[17000];
static void check(__u32 protocol, __u32 length, int expected, __u32 expectedOffset, __u32 expectedProtocol, unsigned expectedLoads)
{
    struct __sk_buff context = { .len = length, .data = packet };
    __u32 offset = 40;
    loads = 0;
    int result = skipIpv6Extensions(&context, &offset, &protocol);
    assert((result == 0) == (expected == 0));
    if (!result) {
        assert(offset == expectedOffset);
        assert(protocol == expectedProtocol);
    }
    assert(loads == expectedLoads);
}
int main(void)
{
    check(6, 44, 0, 40, 6, 0);
    check(17, 44, 0, 40, 17, 0);
    for (unsigned index = 0; index < 3; index++) {
        __u32 protocol = index == 0 ? 0 : index == 1 ? 43 : 60;
        packet[40] = 17; packet[41] = 0;
        check(protocol, 52, 0, 48, 17, 1);
        packet[41] = 1;
        check(protocol, 60, 0, 56, 17, 1);
        check(protocol, 55, -1, 0, 0, 1);
        check(protocol, 41, -1, 0, 0, 1);
        packet[41] = 255;
        check(protocol, 2092, 0, 2088, 17, 1);
        check(protocol, 2087, -1, 0, 0, 1);
    }
    // Mixed options, routing, AH and UDP use their different length units.
    memset(packet, 0, sizeof(packet));
    packet[40] = 43; packet[48] = 60; packet[56] = 51;
    packet[64] = 17; packet[65] = 4;
    check(0, 92, 0, 88, 17, 4);
    packet[65] = 0; check(0, 92, -1, 0, 0, 4);
    packet[65] = 1; check(0, 92, -1, 0, 0, 4);
    packet[65] = 2; check(0, 84, 0, 80, 17, 4);
    packet[65] = 3; check(0, 92, -1, 0, 0, 4);
    packet[65] = 254; check(0, 1092, 0, 1088, 17, 4);
    packet[65] = 255; check(0, 1100, -1, 0, 0, 4);
    // Unsupported/encrypted/fragmented protocols are never mistaken for ports.
    for (__u32 protocol = 0; protocol < 256; protocol++) {
        if (protocol == 0 || protocol == 6 || protocol == 17 || protocol == 43 || protocol == 51 || protocol == 60)
            continue;
        check(protocol, sizeof(packet), -1, 0, 0, 0);
    }
    // Eight extension headers allowed; the ninth is rejected before loading it.
    memset(packet, 0, sizeof(packet));
    for (unsigned index = 0; index < 8; index++) packet[40 + index * 8] = 60;
    packet[96] = 6;
    check(60, 108, 0, 104, 6, 8);
    packet[96] = 60; packet[104] = 6;
    check(60, 116, -1, 0, 0, 8);
    // Maximum option lengths still obey the bounded count and SKB size.
    for (unsigned index = 0; index < 8; index++) {
        packet[40 + index * 2048] = index == 7 ? 17 : 60;
        packet[41 + index * 2048] = 255;
    }
    check(60, 16428, 0, 16424, 17, 8);
    check(60, 16423, -1, 0, 0, 8);
    return 0;
}
