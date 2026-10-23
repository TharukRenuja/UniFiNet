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
            NSData *linkSsid = [interface ssidData];
            NSString *linkBssid = [interface bssid];
            CWChannel *linkChannel = [interface wlanChannel];
            CWInterfaceMode mode = [interface interfaceMode];
            CWPHYMode phy = [interface activePHYMode];
            CWSecurity security = [interface security];
            BOOL service = [interface serviceActive];
            NSInteger linkRssi = [interface rssiValue];
            NSInteger linkNoise = [interface noiseMeasurement];
            double rate = [interface transmitRate];
            (void)linkSsid; (void)linkBssid; (void)linkChannel; (void)mode;
            (void)phy; (void)security; (void)service; (void)linkRssi; (void)linkNoise; (void)rate;
            NSSet<CWNetwork *> *cache = [interface cachedScanResults];
            for (CWNetwork *network in cache) {
                NSData *ssid = [network ssidData];
                NSString *bssid = [network bssid];
                NSData *ies = [network informationElementData];
                CWChannel *channel = [network wlanChannel];
                NSInteger number = [channel channelNumber];
                CWChannelBand band = [channel channelBand];
                CWChannelWidth width = [channel channelWidth];
                NSInteger rssi = [network rssiValue];
                NSInteger noise = [network noiseMeasurement];
                NSInteger interval = [network beaconInterval];
                BOOL ibss = [network ibss];
                (void)ssid; (void)bssid; (void)ies; (void)number; (void)band;
                (void)width; (void)rssi; (void)noise; (void)interval; (void)ibss;
            }
        }
    }
}

// Compile-only active-scan signature; no test harness invokes this function.
void checkScanApi(CWInterface *interface) {
    NSError *error = nil;
    NSSet<CWNetwork *> *networks = [interface scanForNetworksWithSSID:nil includeHidden:NO error:&error];
    NSString *domain = [error domain];
    NSInteger code = [error code];
    (void)networks; (void)domain; (void)code;
}

// Compile-only event selectors; actual observation uses the Rust delegate/harness.
@interface unifinetConnectionFixture : NSObject <CWEventDelegate>
@end
@implementation unifinetConnectionFixture
- (void)linkDidChangeForWiFiInterfaceWithName:(NSString *)name { (void)name; }
- (void)powerStateDidChangeForWiFiInterfaceWithName:(NSString *)name { (void)name; }
- (void)clientConnectionInterrupted {}
- (void)clientConnectionInvalidated {}
@end
void checkConnectionEvents(CWWiFiClient *client, id<CWEventDelegate> delegate) {
    NSError *error = nil;
    [client setDelegate:delegate];
    BOOL started = [client startMonitoringEventWithType:CWEventTypeLinkDidChange error:&error];
    BOOL stopped = [client stopMonitoringAllEventsAndReturnError:&error];
    [client setDelegate:nil];
    (void)started; (void)stopped;
}
