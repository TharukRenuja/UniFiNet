// Compile-only WinHTTP declarations; no script fetch, execution or proxy mutation.
#include <windows.h>
#include <winhttp.h>
#include <stddef.h>
typedef BOOL (WINAPI *pacApi)(HINTERNET, LPCWSTR, WINHTTP_AUTOPROXY_OPTIONS *, WINHTTP_PROXY_INFO *);
_Static_assert(_Generic(&WinHttpGetProxyForUrl, pacApi: 1, default: 0), "PAC resolver ABI");
_Static_assert(WINHTTP_AUTOPROXY_CONFIG_URL == 2, "Explicit PAC option");
#ifdef _WIN64
_Static_assert(sizeof(WINHTTP_AUTOPROXY_OPTIONS) == 32, "PAC options layout");
_Static_assert(offsetof(WINHTTP_AUTOPROXY_OPTIONS, lpszAutoConfigUrl) == 8, "PAC URL offset");
_Static_assert(sizeof(WINHTTP_PROXY_INFO) == 24, "Proxy output layout");
#endif
