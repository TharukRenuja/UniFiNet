// Compile-only Windows SDK/MinGW checks; no native RAS query or connection action.
#define WINVER 0x0601
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <ras.h>
#include <raserror.h>
#include <stddef.h>
_Static_assert(offsetof(RASCONNW, hrasconn) == 4, "packed borrowed handle offset");
_Static_assert(offsetof(RASCONNW, szDeviceType) == 526, "device type offset");
_Static_assert(offsetof(RASCONNW, dwSubEntry) == 1340, "subentry offset");
_Static_assert(offsetof(RASCONNW, guidEntry) == 1344, "entry GUID offset");
_Static_assert(offsetof(RASCONNW, dwFlags) == 1360, "flags offset");
_Static_assert(offsetof(RASCONNSTATUSW, rasconnstate) == 4, "state offset");
_Static_assert(offsetof(RASCONNSTATUSW, dwError) == 8, "connection error offset");
_Static_assert(ERROR_BUFFER_TOO_SMALL == 603, "RAS resize code");
DWORD checkRasEnum(RASCONNW *rows,DWORD *bytes,DWORD *count) { return RasEnumConnectionsW(rows,bytes,count); }
DWORD checkRasStatus(HRASCONN handle,RASCONNSTATUSW *status) { return RasGetConnectStatusW(handle,status); }

// This MinGW header omits modern tails; only Microsoft SDK proves these full layouts.
#if !defined(__MINGW32__)
_Static_assert(sizeof(RASCONNW) == 1388, "modern RASCONNW x64 size");
_Static_assert(offsetof(RASCONNW, guidCorrelationId) == 1372, "modern correlation GUID offset");
_Static_assert(sizeof(RASCONNSTATUSW) == 608, "modern RASCONNSTATUSW size");
_Static_assert(offsetof(RASCONNSTATUSW, rasconnsubstate) == 604, "modern substate offset");
#endif

typedef DWORD (WINAPI *rasHangupApi)(HRASCONN);
typedef DWORD (WINAPI *rasStatusApi)(HRASCONN, RASCONNSTATUSW *);
_Static_assert(_Generic(&RasHangUpW, rasHangupApi: 1, default: 0), "RAS hangup ABI");
_Static_assert(_Generic(&RasGetConnectStatusW, rasStatusApi: 1, default: 0), "RAS status ABI");
_Static_assert(ERROR_INVALID_HANDLE == 6, "RAS completion sentinel");
