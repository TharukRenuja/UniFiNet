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
int main(void) { return 0; }
