// Compile-only Apple SDK ABI contract. No network operation.
#include <stddef.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/in_var.h>
#include <netinet6/in6_var.h>
_Static_assert(sizeof(struct ifaliasreq)==64,"IPv4 alias size");
_Static_assert(offsetof(struct ifaliasreq,ifra_addr)==16,"IPv4 address offset");
_Static_assert(offsetof(struct ifaliasreq,ifra_mask)==48,"IPv4 mask offset");
_Static_assert(sizeof(struct in6_aliasreq)==128,"IPv6 alias size");
_Static_assert(offsetof(struct in6_aliasreq,ifra_addr)==16,"IPv6 address offset");
_Static_assert(offsetof(struct in6_aliasreq,ifra_prefixmask)==72,"IPv6 mask offset");
_Static_assert(offsetof(struct in6_aliasreq,ifra_flags)==100,"IPv6 flags offset");
_Static_assert(offsetof(struct in6_aliasreq,ifra_lifetime)==104,"IPv6 lifetime offset");
_Static_assert(offsetof(struct in6_addrlifetime,ia6t_vltime)==16,"valid lifetime offset");
_Static_assert(offsetof(struct in6_addrlifetime,ia6t_pltime)==20,"preferred lifetime offset");
_Static_assert(SIOCAIFADDR==0x8040691aUL,"IPv4 ioctl");
_Static_assert(SIOCAIFADDR_IN6==0x8080691aUL,"IPv6 ioctl");
_Static_assert(SIOCDIFADDR == (0x80000000UL | (sizeof(struct ifreq)<<16) | 0x6919), "IPv4 delete ioctl");
_Static_assert(SIOCDIFADDR_IN6 == (0x80000000UL | (sizeof(struct in6_ifreq)<<16) | 0x6919), "IPv6 delete ioctl");
_Static_assert(offsetof(struct in6_ifreq,ifr_ifru)==16,"IPv6 query union offset");
_Static_assert(IN6_IFF_TENTATIVE==2,"tentative flag");
int main(void) {return 0;}
