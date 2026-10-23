#include <sys/socket.h>
#include <sys/kern_control.h>
#include <sys/ioctl.h>
#include <net/if_utun.h>
#include <stddef.h>
_Static_assert(sizeof(struct sockaddr_ctl)==32,"control socket layout");
_Static_assert(sizeof(struct ctl_info)==100,"control lookup layout");
_Static_assert(offsetof(struct sockaddr_ctl,sc_unit)==8,"unit offset");
_Static_assert(AF_INET==2 && AF_INET6==30,"utun family translation");
_Static_assert(UTUN_OPT_IFNAME==2,"name option");
int main(void) { return 0; }
