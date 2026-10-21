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
int main(void) { return 0; }
