// Compile against the Windows SDK before running the Rust native proof.
#include <windows.h>
#include <wlanapi.h>
#include <stddef.h>
_Static_assert(sizeof(WLAN_RADIO_STATE) == 772, "radio ABI size");
_Static_assert(offsetof(WLAN_RADIO_STATE, PhyRadioState) == 4, "radio ABI array offset");
_Static_assert(sizeof(WLAN_PHY_RADIO_STATE) == 12, "PHY ABI size");
_Static_assert(offsetof(WLAN_PHY_RADIO_STATE, dot11SoftwareRadioState) == 4, "software state offset");
_Static_assert(offsetof(WLAN_PHY_RADIO_STATE, dot11HardwareRadioState) == 8, "hardware state offset");
_Static_assert(dot11_radio_state_on == 1 && dot11_radio_state_off == 2 && dot11_radio_state_unknown == 0, "native radio values");
_Static_assert(wlan_intf_opcode_radio_state == 4, "native radio opcode");
_Static_assert(sizeof(WLAN_BSS_ENTRY) == 360, "BSS ABI size");
_Static_assert(offsetof(WLAN_BSS_LIST, wlanBssEntries) == 8, "BSS list alignment");
_Static_assert(offsetof(WLAN_BSS_ENTRY, bInRegDomain) == 64, "native BOOLEAN offset");
_Static_assert(sizeof(((WLAN_BSS_ENTRY *)0)->bInRegDomain) == 1, "native BOOLEAN size");
_Static_assert(offsetof(WLAN_BSS_ENTRY, ulIeOffset) == 352, "BSS IE relative offset field");
_Static_assert(offsetof(WLAN_BSS_ENTRY, ulIeSize) == 356, "BSS IE size field");
_Static_assert(sizeof(WLAN_RATE_SET) == 256, "native rate-set storage size");
_Static_assert(sizeof(WLAN_CONNECTION_ATTRIBUTES) == 604, "connection ABI size");
_Static_assert(offsetof(WLAN_CONNECTION_ATTRIBUTES, wlanAssociationAttributes) == 520, "association offset");
_Static_assert(offsetof(WLAN_CONNECTION_ATTRIBUTES, wlanSecurityAttributes) == 588, "security offset");
_Static_assert(sizeof(WLAN_ASSOCIATION_ATTRIBUTES) == 68, "association ABI size");
_Static_assert(sizeof(WLAN_SECURITY_ATTRIBUTES) == 16, "security ABI size");
_Static_assert(wlan_intf_opcode_current_connection == 7, "connection opcode");
_Static_assert(ERROR_INVALID_STATE == 5023, "native invalid-state code");
// Compile-only signature check; main never calls this RF operation.
DWORD checkScanApi(HANDLE handle, const GUID *guid) { return WlanScan(handle, guid, NULL, NULL, NULL); }
_Static_assert(sizeof(WLAN_REASON_CODE) == 4, "scan-failure reason size");
_Static_assert(sizeof(WLAN_NOTIFICATION_DATA) == 40, "notification ABI size");
_Static_assert(offsetof(WLAN_NOTIFICATION_DATA, InterfaceGuid) == 8, "notification GUID offset");
_Static_assert(offsetof(WLAN_NOTIFICATION_DATA, dwDataSize) == 24, "notification payload size offset");
_Static_assert(offsetof(WLAN_NOTIFICATION_DATA, pData) == 32, "notification payload pointer offset");
_Static_assert(WLAN_NOTIFICATION_SOURCE_ACM == 8, "ACM source code");
_Static_assert(wlan_notification_acm_scan_complete == 7 && wlan_notification_acm_scan_fail == 8 && wlan_notification_acm_interface_removal == 14, "notification codes");
VOID CALLBACK checkScanCallback(PWLAN_NOTIFICATION_DATA data, PVOID context) { (void)data; (void)context; }
DWORD checkNotificationApi(HANDLE handle) { return WlanRegisterNotification(handle, WLAN_NOTIFICATION_SOURCE_ACM, FALSE, checkScanCallback, NULL, NULL, NULL); }
BOOL checkThreadIdentityApi(PHANDLE token) { return OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, FALSE, token); }
int main(void) { return 0; }

_Static_assert(offsetof(WLAN_CONNECTION_NOTIFICATION_DATA, wlanConnectionMode) == 0, "connection mode offset");
_Static_assert(offsetof(WLAN_CONNECTION_NOTIFICATION_DATA, dot11BssType) == 552, "connection BSS offset");
_Static_assert(offsetof(WLAN_CONNECTION_NOTIFICATION_DATA, bSecurityEnabled) == 556, "connection security BOOL offset");
_Static_assert(offsetof(WLAN_CONNECTION_NOTIFICATION_DATA, wlanReasonCode) == 560, "connection reason offset");
_Static_assert(offsetof(WLAN_CONNECTION_NOTIFICATION_DATA, dwFlags) == 564, "connection flags offset");
_Static_assert(wlan_notification_acm_connection_start == 9 && wlan_notification_acm_connection_complete == 10 && wlan_notification_acm_connection_attempt_fail == 11, "connection notification codes");
_Static_assert(wlan_notification_acm_disconnecting == 20 && wlan_notification_acm_disconnected == 21, "disconnect notification codes");
