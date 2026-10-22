// Compile-only Windows SDK contract; main performs no network operation.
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
_Static_assert(sizeof(((MIB_UNICASTIPADDRESS_ROW *)0)->InterfaceLuid) == 8, "LUID width");
_Static_assert(sizeof(((MIB_UNICASTIPADDRESS_ROW *)0)->OnLinkPrefixLength) == 1, "prefix width");
_Static_assert(sizeof(((MIB_UNICASTIPADDRESS_ROW *)0)->SkipAsSource) == 1, "BOOLEAN width");
_Static_assert(IpPrefixOriginManual == 1 && IpSuffixOriginManual == 1, "manual origin values");
void checkApi(void) {
    VOID (WINAPI *initialize)(PMIB_UNICASTIPADDRESS_ROW) = InitializeUnicastIpAddressEntry;
    DWORD (WINAPI *create)(const MIB_UNICASTIPADDRESS_ROW *) = CreateUnicastIpAddressEntry;
    DWORD (WINAPI *get)(PMIB_UNICASTIPADDRESS_ROW) = GetUnicastIpAddressEntry;
    DWORD (WINAPI *remove)(const MIB_UNICASTIPADDRESS_ROW *) = DeleteUnicastIpAddressEntry;
    (void)initialize; (void)create; (void)get; (void)remove;
}
int main(void) { return 0; }
