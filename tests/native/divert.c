/* Compile-only WinDivert 2.x header contract; no DLL load or driver operation. */
#include <stddef.h>
#include <windivert.h>
_Static_assert(sizeof(WINDIVERT_ADDRESS) == 80, "WinDivert address size changed");
_Static_assert(_Alignof(WINDIVERT_ADDRESS) == 8, "WinDivert address alignment changed");
_Static_assert(offsetof(WINDIVERT_ADDRESS, Network) == 16, "WinDivert network union offset changed");
_Static_assert(WINDIVERT_LAYER_NETWORK == 0, "WinDivert network layer changed");
_Static_assert(WINDIVERT_FLAG_NO_INSTALL == 0x10, "No-install flag changed");
_Static_assert(WINDIVERT_FLAG_FRAGMENTS == 0x20, "Fragment flag changed");
_Static_assert(WINDIVERT_SHUTDOWN_RECV == 1 && WINDIVERT_SHUTDOWN_SEND == 2 && WINDIVERT_SHUTDOWN_BOTH == 3, "Shutdown values changed");
typedef HANDLE (__cdecl *openApi)(const char *, WINDIVERT_LAYER, INT16, UINT64);
typedef BOOL (__cdecl *receiveApi)(HANDLE, void *, UINT, UINT *, UINT64, WINDIVERT_ADDRESS *, UINT *, LPOVERLAPPED);
typedef BOOL (__cdecl *sendApi)(HANDLE, const void *, UINT, UINT *, UINT64, const WINDIVERT_ADDRESS *, UINT, LPOVERLAPPED);
typedef BOOL (__cdecl *shutdownApi)(HANDLE, WINDIVERT_SHUTDOWN);
_Static_assert(_Generic(&WinDivertOpen, openApi: 1, default: 0), "Open ABI changed");
_Static_assert(_Generic(&WinDivertRecvEx, receiveApi: 1, default: 0), "Receive ABI changed");
_Static_assert(_Generic(&WinDivertSendEx, sendApi: 1, default: 0), "Send ABI changed");
_Static_assert(_Generic(&WinDivertShutdown, shutdownApi: 1, default: 0), "Shutdown ABI changed");

typedef BOOL (__cdecl *parameterApi)(HANDLE, WINDIVERT_PARAM, UINT64 *);
typedef BOOL (__cdecl *closeApi)(HANDLE);
_Static_assert(_Generic(&WinDivertGetParam, parameterApi: 1, default: 0), "Parameter ABI changed");
_Static_assert(_Generic(&WinDivertClose, closeApi: 1, default: 0), "Close ABI changed");
typedef BOOL (__cdecl *sendOneApi)(HANDLE, const void *, UINT, UINT *, const WINDIVERT_ADDRESS *);
typedef BOOL (__cdecl *setParameterApi)(HANDLE, WINDIVERT_PARAM, UINT64);
_Static_assert(_Generic(&WinDivertSend, sendOneApi: 1, default: 0), "Single-packet send ABI changed");
_Static_assert(_Generic(&WinDivertSetParam, setParameterApi: 1, default: 0), "Queue parameter ABI changed");
