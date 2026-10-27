// Compile-only SDK signature gate; never link or run this fixture.
#import <NetworkExtension/NetworkExtension.h>
void checkPersonalVpn(void) {
    NEVPNManager *manager = [NEVPNManager sharedManager];
    [manager loadFromPreferencesWithCompletionHandler:^(NSError *error) {
        if (error != nil) return;
        BOOL configured = manager.protocolConfiguration != nil;
        BOOL enabled = manager.enabled;
        BOOL onDemandEnabled = manager.onDemandEnabled;
        NEVPNStatus status = manager.connection.status;
        (void)configured; (void)enabled; (void)onDemandEnabled; (void)status;
    }];
}

void checkPersonalVpnControl(NEVPNConnection *connection) {
    NSError *error = nil;
    BOOL accepted = [connection startVPNTunnelAndReturnError:&error];
    (void)accepted; (void)error;
    [connection stopVPNTunnel];
}
