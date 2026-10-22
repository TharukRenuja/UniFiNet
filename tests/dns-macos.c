// Compile-only real Apple SDK contract; no preference/session operation is invoked.
#include <CoreFoundation/CoreFoundation.h>
#include <SystemConfiguration/SystemConfiguration.h>
void checkDnsApi(void) {
    SCPreferencesRef (*create)(CFAllocatorRef, CFStringRef, CFStringRef) = SCPreferencesCreate;
    Boolean (*lock)(SCPreferencesRef, Boolean) = SCPreferencesLock;
    SCNetworkServiceRef (*service)(SCPreferencesRef, CFStringRef) = SCNetworkServiceCopy;
    SCNetworkProtocolRef (*protocol)(SCNetworkServiceRef, CFStringRef) = SCNetworkServiceCopyProtocol;
    CFDictionaryRef (*get)(SCNetworkProtocolRef) = SCNetworkProtocolGetConfiguration;
    Boolean (*set)(SCNetworkProtocolRef, CFDictionaryRef) = SCNetworkProtocolSetConfiguration;
    Boolean (*commit)(SCPreferencesRef) = SCPreferencesCommitChanges;
    Boolean (*apply)(SCPreferencesRef) = SCPreferencesApplyChanges;
    Boolean (*unlock)(SCPreferencesRef) = SCPreferencesUnlock;
    (void)create; (void)lock; (void)service; (void)protocol; (void)get;
    (void)set; (void)commit; (void)apply; (void)unlock;
}
int main(void) {return 0;}
