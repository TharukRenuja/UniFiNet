// Compile-only Apple SDK contracts; no preferences write or connection action.
#include <CoreFoundation/CoreFoundation.h>
#include <SystemConfiguration/SystemConfiguration.h>
_Static_assert(kSCNetworkConnectionInvalid == -1, "invalid service status sentinel");
void checkServiceInventory(void) {
    SCPreferencesRef preferences = SCPreferencesCreate(NULL, CFSTR("unifinet"), NULL);
    if (!preferences) return;
    CFArrayRef services = SCNetworkServiceCopyAll(preferences);
    if (services && CFArrayGetCount(services) > 0) {
        SCNetworkServiceRef service = (SCNetworkServiceRef)CFArrayGetValueAtIndex(services, 0);
        SCNetworkInterfaceRef interface = SCNetworkServiceGetInterface(service);
        if (!interface) { CFRelease(services); CFRelease(preferences); return; }
        CFStringRef type = SCNetworkInterfaceGetInterfaceType(interface);
        CFStringRef serviceId = SCNetworkServiceGetServiceID(service);
        Boolean enabled = SCNetworkServiceGetEnabled(service);
        if (CFEqual(type, kSCNetworkInterfaceTypePPP)) {
            SCNetworkConnectionRef connection = SCNetworkConnectionCreateWithServiceID(NULL, serviceId, NULL, NULL);
            if (connection) {
                SCNetworkConnectionStatus status = SCNetworkConnectionGetStatus(connection);
                CFRelease(connection);
                (void)status;
            }
        }
        (void)enabled;
    }
    if (services) CFRelease(services);
    if (preferences) CFRelease(preferences);
}

typedef Boolean (*pppStopApi)(SCNetworkConnectionRef, Boolean);
_Static_assert(_Generic(&SCNetworkConnectionStop, pppStopApi: 1, default: 0), "PPP stop ABI");
_Static_assert(kSCNetworkConnectionDisconnected == 0, "PPP current disconnected status");
