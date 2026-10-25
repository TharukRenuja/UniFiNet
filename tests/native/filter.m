// Compile-only ABI constants used by the Rust metadata decoder. No provider is instantiated.
#import <NetworkExtension/NetworkExtension.h>
#include <sys/socket.h>
#include <netinet/in.h>
_Static_assert(AF_INET == 2 && AF_INET6 == 30, "Darwin endpoint family constants changed");
_Static_assert(SOCK_STREAM == 1 && SOCK_DGRAM == 2, "Darwin socket type constants changed");
_Static_assert(IPPROTO_TCP == 6 && IPPROTO_UDP == 17, "Darwin transport constants changed");
_Static_assert(NETrafficDirectionAny == 0 && NETrafficDirectionInbound == 1 && NETrafficDirectionOutbound == 2, "NetworkExtension direction constants changed");

#import <SystemExtensions/SystemExtensions.h>
_Static_assert(OSSystemExtensionRequestCompleted == 0 && OSSystemExtensionRequestWillCompleteAfterReboot == 1, "System extension request result constants changed");
_Static_assert(OSSystemExtensionReplacementActionCancel == 0 && OSSystemExtensionReplacementActionReplace == 1, "System extension replacement action constants changed");

_Static_assert(NEFilterReportFrequencyNone == 0 && NEFilterReportFrequencyLow == 1 && NEFilterReportFrequencyMedium == 2 && NEFilterReportFrequencyHigh == 3, "Filter report frequency constants changed");
_Static_assert(NEFilterReportEventFlowClosed == 3 && NEFilterReportEventStatistics == 4, "Filter byte-count report events changed");
