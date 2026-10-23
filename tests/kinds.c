// Compile-only native fields used by the interface-kind adapters.
#include <stddef.h>
#if defined(__linux__)
#include <linux/rtnetlink.h>
_Static_assert(offsetof(struct ifinfomsg, ifi_type) == 2, "native ARPHRD offset");
_Static_assert(sizeof(((struct ifinfomsg *)0)->ifi_type) == 2, "native ARPHRD width");
#elif defined(_WIN32)
#include <winsock2.h>
#include <ws2ipdef.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <ipifcons.h>
_Static_assert(IF_TYPE_TUNNEL == 131, "conditional tunnel type");
_Static_assert(sizeof(((MIB_IF_ROW2 *)0)->Type) == 4, "native IF_TYPE width");
_Static_assert(sizeof(((MIB_IF_ROW2 *)0)->TunnelType) == 4, "native encapsulation width");
#elif defined(__APPLE__)
#include <sys/types.h>
#include <net/if.h>
#include <net/route.h>
_Static_assert(sizeof(((struct if_msghdr2 *)0)->ifm_index) == 2, "native index width");
_Static_assert(sizeof(((struct if_data64 *)0)->ifi_type) == 1, "native IFT width");
#endif
