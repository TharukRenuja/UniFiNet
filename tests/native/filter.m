// Compile-only ABI constants used by the Rust metadata decoder. No provider is instantiated.
#import <NetworkExtension/NetworkExtension.h>
#include <sys/socket.h>
#include <netinet/in.h>
_Static_assert(AF_INET == 2 && AF_INET6 == 30, "Darwin endpoint family constants changed");
_Static_assert(SOCK_STREAM == 1 && SOCK_DGRAM == 2, "Darwin socket type constants changed");
_Static_assert(IPPROTO_TCP == 6 && IPPROTO_UDP == 17, "Darwin transport constants changed");
_Static_assert(NETrafficDirectionAny == 0 && NETrafficDirectionInbound == 1 && NETrafficDirectionOutbound == 2, "NetworkExtension direction constants changed");
