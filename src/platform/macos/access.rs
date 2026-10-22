//! One-shot Core Location status evidence; no consent requests or location collection.
#![allow(non_snake_case)]
use crate::system::wifi::{macosLocationAuthorization, macosWifiLocationAccess};
fn translate(servicesEnabled: bool, nativeStatus: i32) -> macosWifiLocationAccess {
    let authorization = match nativeStatus {
        0 => macosLocationAuthorization::notDetermined,
        1 => macosLocationAuthorization::restricted,
        2 => macosLocationAuthorization::denied,
        3 => macosLocationAuthorization::authorizedAlways,
        4 => macosLocationAuthorization::authorizedWhenInUse,
        other => macosLocationAuthorization::unknown(other),
    };
    macosWifiLocationAccess {
        servicesEnabled,
        authorization,
    }
}
#[cfg(target_os = "macos")]
pub(crate) fn readLocationAccess(
    deadline: std::time::Instant,
) -> std::io::Result<macosWifiLocationAccess> {
    use crate::system::timeout::remaining;
    use objc2::rc::autoreleasepool;
    use objc2_core_location::CLLocationManager;
    remaining(deadline)?;
    autoreleasepool(|_| {
        let servicesEnabled = unsafe { CLLocationManager::locationServicesEnabled_class() };
        remaining(deadline)?;
        // Compatibility read avoids creating a run-loop-bound manager in a worker query.
        #[allow(deprecated)]
        let nativeStatus = unsafe { CLLocationManager::authorizationStatus_class() }.0;
        remaining(deadline)?;
        Ok(translate(servicesEnabled, nativeStatus))
    })
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn nativeStatusAndGlobalSwitchRemainIndependent() {
        for (code, expected) in [
            (0, macosLocationAuthorization::notDetermined),
            (1, macosLocationAuthorization::restricted),
            (2, macosLocationAuthorization::denied),
            (3, macosLocationAuthorization::authorizedAlways),
            (4, macosLocationAuthorization::authorizedWhenInUse),
            (-7, macosLocationAuthorization::unknown(-7)),
            (99, macosLocationAuthorization::unknown(99)),
        ] {
            for enabled in [false, true] {
                let snapshot = translate(enabled, code);
                assert_eq!(snapshot.servicesEnabled, enabled);
                assert_eq!(snapshot.authorization, expected);
            }
        }
    }
}
