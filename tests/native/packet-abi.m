// Compile-only declaration check for the handwritten Rust packet-handler bridge.
#import <NetworkExtension/NetworkExtension.h>
#import <Network/Network.h>
_Static_assert(sizeof(NSUInteger) == sizeof(unsigned long), "Packet length width changed");
_Static_assert(sizeof(NEFilterPacketProviderVerdict) == sizeof(NSInteger), "Packet verdict width changed");
_Static_assert(NEFilterPacketProviderVerdictAllow == 0 && NEFilterPacketProviderVerdictDrop == 1 && NEFilterPacketProviderVerdictDelay == 2, "Packet verdict constants changed");
typedef NEFilterPacketProviderVerdict (^expectedPacketHandler)(NEFilterPacketContext *, nw_interface_t, NETrafficDirection, const void *, unsigned long);
_Static_assert(__builtin_types_compatible_p(NEFilterPacketHandler, expectedPacketHandler), "Packet callback ABI changed");
void verifyPacketProperty(NEFilterPacketProvider *provider, expectedPacketHandler handler) {
    provider.packetHandler = handler;
    NEFilterPacketHandler readback = provider.packetHandler;
    (void)readback;
}

void verifyDelayedPacket(NEFilterPacketProvider *provider, NEFilterPacketContext *context) {
    NEPacket *packet = [provider delayCurrentPacket:context];
    [provider allowPacket:packet];
}
