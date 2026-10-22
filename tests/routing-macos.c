// Compile against the real Apple SDK; main performs no route query or mutation.
#include <stddef.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <net/route.h>
#include <net/if_dl.h>
#include <netinet/in.h>
_Static_assert(sizeof(struct rt_msghdr) == 92, "route header size");
_Static_assert(offsetof(struct rt_msghdr, rtm_index) == 4, "scope index offset");
_Static_assert(offsetof(struct rt_msghdr, rtm_flags) == 8, "flags offset");
_Static_assert(offsetof(struct rt_msghdr, rtm_addrs) == 12, "address mask offset");
_Static_assert(offsetof(struct rt_msghdr, rtm_seq) == 20, "sequence offset");
_Static_assert(sizeof(((struct rt_msghdr *)0)->rtm_index) == 2, "scope index width");
_Static_assert(sizeof(struct sockaddr_dl) == 20, "link sockaddr size");
_Static_assert(offsetof(struct sockaddr_dl, sdl_index) == 2, "link index offset");
_Static_assert(sizeof(struct sockaddr_in) == 16 && offsetof(struct sockaddr_in, sin_addr) == 4, "IPv4 sockaddr layout");
_Static_assert(sizeof(struct sockaddr_in6) == 28 && offsetof(struct sockaddr_in6, sin6_addr) == 8 && offsetof(struct sockaddr_in6, sin6_scope_id) == 24, "IPv6 sockaddr layout");
_Static_assert(RTM_VERSION == 5 && RTM_ADD == 1 && RTM_DELETE == 2, "route operation values");
_Static_assert(RTF_UP == 1 && RTF_GATEWAY == 2 && RTF_HOST == 4 && RTF_STATIC == 0x800 && RTF_IFSCOPE == 0x1000000, "route flags");
_Static_assert(RTF_CLONING == 0x100 && RTF_PRCLONING == 0x10000 && RTF_IFREF == 0x4000000, "native bookkeeping flags");
_Static_assert(RTA_DST == 1 && RTA_GATEWAY == 2 && RTA_NETMASK == 4 && RTA_IFP == 16, "address mask flags");
_Static_assert(AF_INET == 2 && AF_INET6 == 30 && AF_LINK == 18, "native address families");
int main(void) { return 0; }
