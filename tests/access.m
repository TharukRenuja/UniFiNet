// Compile-only public SDK gate. No authorization request or coordinate collection.
#import <CoreLocation/CoreLocation.h>
_Static_assert(kCLAuthorizationStatusNotDetermined == 0, "not determined code");
_Static_assert(kCLAuthorizationStatusRestricted == 1, "restricted code");
_Static_assert(kCLAuthorizationStatusDenied == 2, "denied code");
_Static_assert(kCLAuthorizationStatusAuthorizedAlways == 3, "always code");
_Static_assert(kCLAuthorizationStatusAuthorizedWhenInUse == 4, "when-in-use code");
void checkAccessApi(void) {
    @autoreleasepool {
        BOOL enabled = [CLLocationManager locationServicesEnabled];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        CLAuthorizationStatus status = [CLLocationManager authorizationStatus];
#pragma clang diagnostic pop
        (void)enabled; (void)status;
    }
}
