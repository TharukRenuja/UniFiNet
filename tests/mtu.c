// SDK compile-only contract checks; main performs no native change.
#if defined(_WIN32)
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#ifndef NTDDI_VERSION
#define NTDDI_VERSION 0x06000000
#endif
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <stddef.h>
_Static_assert(sizeof(((MIB_IPINTERFACE_ROW *)0)->NlMtu) == 4, "MTU field width");
_Static_assert(sizeof(((MIB_IPINTERFACE_ROW *)0)->InterfaceLuid) == 8, "LUID width");
_Static_assert(sizeof(((MIB_IPINTERFACE_ROW *)0)->ForwardingEnabled) == 1, "BOOLEAN native width");
_Static_assert(MIB_IF_ADMIN_STATUS_UP == 1 && MIB_IF_ADMIN_STATUS_DOWN == 2, "native admin states");
void checkApi(PMIB_IPINTERFACE_ROW row) {
    DWORD (WINAPI *getRow)(PMIB_IPINTERFACE_ROW) = GetIpInterfaceEntry;
    DWORD (WINAPI *setRow)(PMIB_IPINTERFACE_ROW) = SetIpInterfaceEntry;
    DWORD (WINAPI *setAdmin)(PMIB_IFROW) = SetIfEntry;
    (void)getRow; (void)setRow; (void)setAdmin; (void)row;
}
#elif defined(__APPLE__)
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/sockio.h>
#include <net/if.h>
#include <stddef.h>
_Static_assert(IFNAMSIZ == 16, "interface name capacity");
_Static_assert(sizeof(struct ifreq) == 32, "ifreq ABI size");
_Static_assert(offsetof(struct ifreq, ifr_name) == 0, "interface name offset");
_Static_assert(offsetof(struct ifreq, ifr_mtu) == 16, "MTU union offset");
_Static_assert(sizeof(((struct ifreq *)0)->ifr_mtu) == 4, "MTU field width");
_Static_assert(sizeof(((struct ifreq *)0)->ifr_flags) == 2, "native flags width");
_Static_assert(SIOCSIFFLAGS == _IOW('i', 16, struct ifreq), "native flag setter");
_Static_assert(SIOCGIFFLAGS == _IOWR('i', 17, struct ifreq), "native flag getter");
_Static_assert(SIOCSIFMTU == _IOW('i', 52, struct ifreq), "native ioctl encoding");
#else
#error "Compile using a Windows or macOS SDK"
#endif
int main(void) { return 0; }
