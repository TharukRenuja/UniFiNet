/* Compile/run on macOS with its real SDK before accepting the libproc socket ABI. */
#include <stddef.h>
#include <sys/types.h>
#include <sys/proc_info.h>
#include <net/route.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <netinet/in.h>
#include <libproc.h>
#include <SystemConfiguration/SystemConfiguration.h>
_Static_assert(_Generic(&SCError, int (*)(void): 1, default: 0), "SCError signature changed");
_Static_assert(_Generic(&SCDynamicStoreCopyValue, CFPropertyListRef (*)(SCDynamicStoreRef, CFStringRef): 1, default: 0), "Dynamic Store copy signature changed");
_Static_assert(kSCStatusNoKey == 1004, "Dynamic Store missing-key status changed");
_Static_assert(PROC_PIDPATHINFO_MAXSIZE == 4096, "proc_pidpath buffer ABI changed");
_Static_assert(_Generic(&proc_pidpath, int (*)(int, void *, uint32_t): 1, default: 0), "proc_pidpath signature changed");
_Static_assert(sizeof(struct proc_fileinfo) == 24, "proc_fileinfo ABI changed");
_Static_assert(sizeof(struct vinfo_stat) == 136, "vinfo_stat ABI changed");
_Static_assert(sizeof(struct in_sockinfo) == 80, "in_sockinfo ABI changed");
_Static_assert(sizeof(struct tcp_sockinfo) == 120, "tcp_sockinfo ABI changed");
_Static_assert(sizeof(struct un_sockinfo) == 528, "un_sockinfo ABI changed");
_Static_assert(sizeof(struct socket_info) == 768, "socket_info ABI changed");
_Static_assert(sizeof(struct socket_fdinfo) == 792, "socket_fdinfo ABI changed");
_Static_assert(offsetof(struct socket_fdinfo, psi) == 24, "socket_fdinfo layout changed");
_Static_assert(offsetof(struct socket_info, soi_family) == 160, "socket family layout changed");
_Static_assert(offsetof(struct socket_info, soi_kind) == 232, "socket discriminator layout changed");
_Static_assert(offsetof(struct socket_info, soi_proto) == 240, "socket union layout changed");
_Static_assert(offsetof(struct in_sockinfo, insi_laddr) == 48, "IP address layout changed");
_Static_assert(sizeof(struct rt_msghdr) == 92, "routing header ABI changed");
_Static_assert(offsetof(struct sockaddr_dl, sdl_data) == 8, "link sockaddr ABI changed");
_Static_assert(offsetof(struct sockaddr_in, sin_addr) == 4, "IPv4 sockaddr layout changed");
_Static_assert(offsetof(struct sockaddr_in6, sin6_addr) == 8, "IPv6 sockaddr layout changed");
_Static_assert(offsetof(struct sockaddr_in6, sin6_scope_id) == 24, "IPv6 scope layout changed");
_Static_assert(offsetof(struct rt_msghdr, rtm_flags) == 8, "routing flags offset changed");
_Static_assert(offsetof(struct rt_msghdr, rtm_addrs) == 12, "routing addresses offset changed");
_Static_assert(offsetof(struct rt_msghdr, rtm_pid) == 16, "routing PID offset changed");
_Static_assert(offsetof(struct rt_msghdr, rtm_seq) == 20, "routing sequence offset changed");
_Static_assert(offsetof(struct rt_msghdr, rtm_errno) == 24, "routing error offset changed");
_Static_assert(RTF_IFSCOPE == 0x1000000, "routing scope flag changed");
_Static_assert(sizeof(((struct rt_msghdr *)0)->rtm_index) == 2, "routing scope width changed");
_Static_assert(offsetof(struct rt_msghdr, rtm_index) == 4, "routing index offset changed");
_Static_assert(sizeof(struct sockaddr_dl) == 20, "routing link request size changed");
int main(void) { return 0; }

_Static_assert(sizeof(struct ifa_msghdr) == 20, "address notification header ABI changed");
_Static_assert(sizeof(struct if_msghdr) == 112, "link notification header ABI changed");
_Static_assert(sizeof(struct if_msghdr2) == 160, "extended link notification header ABI changed");
_Static_assert(offsetof(struct ifa_msghdr, ifam_addrs) == 4, "address notification mask offset changed");
_Static_assert(offsetof(struct if_msghdr, ifm_addrs) == 4, "link notification mask offset changed");
_Static_assert(offsetof(struct if_msghdr2, ifm_addrs) == 4, "extended link notification mask offset changed");
