//! Persistent DNS preference transaction on an explicitly selected existing service.
#![allow(non_snake_case, non_camel_case_types)]
use crate::{
    control::dns::{finishMacosDns, macosDnsProgress, macosDnsRequest},
    system::timeout::remaining,
};
use std::{io, ptr, time::Instant};
use system_configuration::{
    core_foundation::{
        array::CFArray,
        base::{CFType, TCFType},
        dictionary::{CFDictionaryCreateMutableCopy, CFDictionarySetValue},
        string::CFString,
    },
    sys::{network_configuration::*, preferences::*},
};
#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCError() -> i32;
}
struct lockedPreferences {
    value: CFType,
    locked: bool,
}
impl Drop for lockedPreferences {
    fn drop(&mut self) {
        if self.locked {
            unsafe {
                SCPreferencesUnlock(self.value.as_CFTypeRef());
            }
        }
    }
}
fn owned(pointer: *const std::ffi::c_void) -> io::Result<CFType> {
    if pointer.is_null() {
        Err(io::Error::other("Native preferences object unavailable"))
    } else {
        Ok(unsafe { CFType::wrap_under_create_rule(pointer) })
    }
}
fn scOwned(pointer: *const std::ffi::c_void, code: &mut Option<i32>) -> io::Result<CFType> {
    if pointer.is_null() {
        *code = Some(unsafe { SCError() });
    }
    owned(pointer)
}
fn merged(
    current: system_configuration::core_foundation::dictionary::CFDictionaryRef,
    addresses: &[std::net::IpAddr],
) -> io::Result<CFType> {
    let dictionary = unsafe { CFDictionaryCreateMutableCopy(ptr::null(), 0, current) };
    let owner = owned(dictionary.cast())?;
    let strings: Vec<_> = addresses
        .iter()
        .map(|value| CFString::new(&value.to_string()))
        .collect();
    let servers = CFArray::from_CFTypes(&strings);
    let key = CFString::new("ServerAddresses");
    unsafe {
        CFDictionarySetValue(dictionary, key.as_CFTypeRef(), servers.as_CFTypeRef());
    }
    Ok(owner)
}
pub(crate) fn setServers(
    deadline: Instant,
    request: &macosDnsRequest,
) -> io::Result<macosDnsProgress> {
    let mut progress = macosDnsProgress::default();
    let mut code = None;
    let name = CFString::new("unifinet");
    let result = (|| {
        remaining(deadline)?;
        let value = scOwned(
            unsafe { SCPreferencesCreate(ptr::null(), name.as_concrete_TypeRef(), ptr::null()) },
            &mut code,
        )?;
        let mut session = lockedPreferences {
            value,
            locked: false,
        };
        let prefs = session.value.as_CFTypeRef();
        if unsafe { SCPreferencesLock(prefs, 0) } == 0 {
            code = Some(unsafe { SCError() });
            return Err(io::Error::other("Native preferences lock failed"));
        }
        session.locked = true;
        let operation = (|| {
            remaining(deadline)?;
            let serviceId = CFString::new(&request.serviceId);
            let service = scOwned(
                unsafe { SCNetworkServiceCopy(prefs, serviceId.as_concrete_TypeRef()) },
                &mut code,
            )?;
            let dns = CFString::new("DNS");
            let protocol = scOwned(
                unsafe {
                    SCNetworkServiceCopyProtocol(service.as_CFTypeRef(), dns.as_concrete_TypeRef())
                },
                &mut code,
            )?;
            let current = unsafe { SCNetworkProtocolGetConfiguration(protocol.as_CFTypeRef()) };
            if current.is_null() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Existing DNS configuration required",
                ));
            }
            let dictionaryOwner = merged(current, &request.servers)?;
            remaining(deadline)?;
            progress.submissionAttempted = true;
            if unsafe {
                SCNetworkProtocolSetConfiguration(
                    protocol.as_CFTypeRef(),
                    dictionaryOwner.as_CFTypeRef().cast(),
                )
            } == 0
            {
                code = Some(unsafe { SCError() });
                return Err(io::Error::other("Native DNS update failed"));
            }
            remaining(deadline)?;
            if unsafe { SCPreferencesCommitChanges(prefs) } == 0 {
                code = Some(unsafe { SCError() });
                return Err(io::Error::other("Native DNS commit failed"));
            }
            progress.preferencesCommitted = true;
            remaining(deadline)?;
            if unsafe { SCPreferencesApplyChanges(prefs) } == 0 {
                code = Some(unsafe { SCError() });
                return Err(io::Error::other("Native DNS apply failed"));
            }
            progress.applyAcknowledged = true;
            Ok(())
        })();
        if unsafe { SCPreferencesUnlock(prefs) } == 0 {
            progress.cleanupFailed = true;
            if code.is_none() {
                code = Some(unsafe { SCError() });
            }
        } else {
            session.locked = false;
        }
        operation
    })();
    finishMacosDns(deadline, result, progress, code)
}

#[cfg(test)]
mod checks {
    use super::*;
    use system_configuration::core_foundation::dictionary::{CFDictionary, CFDictionaryGetValue};
    #[test]
    fn mergePreservesUnknownSettingsAndOriginal() {
        let unknown = CFString::new("UnrecognizedPolicy");
        let value = CFString::new("preserve");
        let key = CFString::new("ServerAddresses");
        let old = CFArray::from_CFTypes(&[CFString::new("192.0.2.1")]);
        let current = CFDictionary::from_CFType_pairs(&[
            (unknown.clone(), value.as_CFType()),
            (key.clone(), old.as_CFType()),
        ]);
        let result = merged(
            current.as_concrete_TypeRef(),
            &["192.0.2.53".parse().unwrap()],
        )
        .unwrap();
        unsafe {
            assert_eq!(
                CFDictionaryGetValue(result.as_CFTypeRef().cast(), unknown.as_CFTypeRef()),
                value.as_CFTypeRef()
            );
            assert_eq!(
                CFDictionaryGetValue(current.as_concrete_TypeRef(), key.as_CFTypeRef()),
                old.as_CFTypeRef()
            );
            assert_ne!(
                CFDictionaryGetValue(result.as_CFTypeRef().cast(), key.as_CFTypeRef()),
                old.as_CFTypeRef()
            );
        }
    }
}
