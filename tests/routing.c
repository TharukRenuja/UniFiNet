// Actual Windows SDK contract only. Main performs no route query or mutation.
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
_Static_assert(sizeof(((MIB_IPFORWARD_ROW2 *)0)->InterfaceLuid) == 8, "native LUID width");
_Static_assert(sizeof(((MIB_IPFORWARD_ROW2 *)0)->DestinationPrefix.PrefixLength) == 1, "native prefix width");
_Static_assert(sizeof(((MIB_IPFORWARD_ROW2 *)0)->Metric) == 4, "native metric width");
_Static_assert(sizeof(((MIB_IPFORWARD_ROW2 *)0)->Publish) == 1, "native BOOLEAN width");
_Static_assert(MIB_IPPROTO_NETMGMT == 3, "management protocol value");
void checkApi(void) {
    DWORD (WINAPI *addRoute)(const MIB_IPFORWARD_ROW2 *) = CreateIpForwardEntry2;
    DWORD (WINAPI *deleteRoute)(const MIB_IPFORWARD_ROW2 *) = DeleteIpForwardEntry2;
    void (WINAPI *initializeRoute)(PMIB_IPFORWARD_ROW2) = InitializeIpForwardEntry;
    (void)addRoute; (void)deleteRoute; (void)initializeRoute;
}
int main(void) { return 0; }
