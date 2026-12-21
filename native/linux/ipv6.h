// SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0-only

#pragma once

// Locate only the visible TCP/UDP header; this does not validate options or authenticate AH.
static __always_inline int skipIpv6Extensions(struct __sk_buff *context, __u32 *offset, __u32 *protocol)
{
#pragma unroll
    for (int index = 0; index < 8; index++) {
        if (*protocol == 6 || *protocol == 17)
            return 0;
        if (*protocol != 0 && *protocol != 43 && *protocol != 60 && *protocol != 51)
            return -1;
        __u8 extension[2] = {};
        if (bpf_skb_load_bytes(context, *offset, extension, sizeof(extension)))
            return -1;
        __u32 headerLength;
        if (*protocol == 51) {
            headerLength = ((__u32)extension[1] + 2) * 4;
            // IPv6 AH includes its fixed fields and uses 8-byte total alignment.
            if (headerLength < 16 || (headerLength & 7))
                return -1;
        } else
            headerLength = ((__u32)extension[1] + 1) * 8;
        if (*offset > context->len || headerLength > context->len - *offset)
            return -1;
        *offset += headerLength;
        *protocol = extension[0];
    }
    return (*protocol == 6 || *protocol == 17) ? 0 : -1;
}
