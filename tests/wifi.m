// Compile on macOS against its public SDK; this fixture is not executed by Cargo.
#import <CoreWLAN/CoreWLAN.h>
void checkWifiApi(void) {
    @autoreleasepool {
        CWWiFiClient *client = [CWWiFiClient sharedWiFiClient];
        NSArray<CWInterface *> *interfaces = [client interfaces];
        for (CWInterface *interface in interfaces) {
            NSString *name = [interface interfaceName];
            BOOL reportedOn = [interface powerOn];
            (void)name;
            (void)reportedOn;
        }
    }
}
