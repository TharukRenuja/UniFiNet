//! Configured PPP/IPSec services; no global Network Extension or encryption claim.
#![allow(non_snake_case)]
use crate::system::vpn::macosConnectionService;
use std::io;
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid native service inventory evidence",
    )
}
fn record(
    id: String,
    kind: String,
    enabled: bool,
    status: Option<i32>,
) -> io::Result<macosConnectionService> {
    if id.is_empty()
        || id.encode_utf16().count() > 256
        || id.chars().any(char::is_control)
        || kind.is_empty()
        || kind.encode_utf16().count() > 128
        || kind.chars().any(char::is_control)
        || status == Some(-1)
    {
        return Err(invalid());
    }
    Ok(macosConnectionService {
        nativeServiceId: id,
        nativeInterfaceType: kind,
        reportedEnabled: enabled,
        nativeConnectionStatus: status,
    })
}
#[cfg(target_os = "macos")]
mod native {
    use super::*;
    use crate::system::{
        timeout::remaining,
        vpn::{macosConnectionServiceSnapshot, macosServiceQueryError},
    };
    use std::{collections::HashSet, ffi::c_void, ptr, time::Instant};
    use system_configuration::{
        core_foundation::{
            array::CFArray,
            base::{CFRange, CFType, TCFType},
            string::{CFString, CFStringGetCharacters},
        },
        sys::{network_configuration::*, preferences::*},
    };
    #[link(name = "SystemConfiguration", kind = "framework")]
    unsafe extern "C" {
        fn SCError() -> i32;
    }
    fn failure() -> io::Error {
        io::Error::other(macosServiceQueryError {
            nativeCode: unsafe { SCError() },
        })
    }
    fn owned(pointer: *const c_void) -> io::Result<CFType> {
        if pointer.is_null() {
            return Err(failure());
        }
        Ok(unsafe { CFType::wrap_under_create_rule(pointer) })
    }
    fn text(
        pointer: system_configuration::core_foundation::string::CFStringRef,
        limit: usize,
        budget: &mut usize,
    ) -> io::Result<(CFString, String)> {
        if pointer.is_null() {
            return Err(failure());
        }
        let value = unsafe { CFType::wrap_under_get_rule(pointer.cast()) }
            .downcast::<CFString>()
            .ok_or_else(invalid)?;
        let count = usize::try_from(value.char_len()).map_err(|_| invalid())?;
        if count > limit || count > *budget {
            return Err(invalid());
        }
        *budget -= count;
        let mut units = vec![0; count];
        unsafe {
            CFStringGetCharacters(
                value.as_concrete_TypeRef(),
                CFRange {
                    location: 0,
                    length: count as isize,
                },
                units.as_mut_ptr(),
            );
        }
        let result = String::from_utf16(&units).map_err(|_| invalid())?;
        Ok((value, result))
    }
    pub(crate) fn read(
        deadline: Instant,
        maxRecords: usize,
    ) -> io::Result<macosConnectionServiceSnapshot> {
        remaining(deadline)?;
        let name = CFString::new("unifinet");
        let preferences = owned(unsafe {
            SCPreferencesCreate(ptr::null(), name.as_concrete_TypeRef(), ptr::null())
        })?;
        remaining(deadline)?;
        let array = owned(unsafe { SCNetworkServiceCopyAll(preferences.as_CFTypeRef()) }.cast())?
            .downcast::<CFArray>()
            .ok_or_else(invalid)?;
        let count = usize::try_from(array.len()).map_err(|_| invalid())?;
        if count > 4096 {
            return Err(invalid());
        }
        let mut result = macosConnectionServiceSnapshot {
            services: Vec::new(),
            truncated: false,
        };
        let mut seen = HashSet::new();
        let mut budget = 512 * 1024usize;
        for index in 0..count {
            remaining(deadline)?;
            let pointer = *array.get(index as isize).ok_or_else(invalid)?;
            if pointer.is_null() {
                return Err(invalid());
            }
            let service = unsafe { CFType::wrap_under_get_rule(pointer) };
            if service.type_of() != unsafe { SCNetworkServiceGetTypeID() } {
                return Err(invalid());
            }
            let interface = unsafe { SCNetworkServiceGetInterface(service.as_CFTypeRef()) };
            if interface.is_null() {
                return Err(failure());
            }
            let interfaceOwner = unsafe { CFType::wrap_under_get_rule(interface) };
            if interfaceOwner.type_of() != unsafe { SCNetworkInterfaceGetTypeID() } {
                return Err(invalid());
            }
            let (nativeType, kind) = text(
                unsafe { SCNetworkInterfaceGetInterfaceType(interface) },
                128,
                &mut budget,
            )?;
            let ppp =
                nativeType == unsafe { CFString::wrap_under_get_rule(kSCNetworkInterfaceTypePPP) };
            let ipsec = nativeType
                == unsafe { CFString::wrap_under_get_rule(kSCNetworkInterfaceTypeIPSec) };
            if !ppp && !ipsec {
                continue;
            }
            if result.services.len() == maxRecords {
                result.truncated = true;
                break;
            }
            let (nativeId, id) = text(
                unsafe { SCNetworkServiceGetServiceID(service.as_CFTypeRef()) },
                256,
                &mut budget,
            )?;
            if !seen.insert(id.clone()) {
                return Err(invalid());
            }
            let enabled = unsafe { SCNetworkServiceGetEnabled(service.as_CFTypeRef()) } != 0;
            let status = if ppp {
                remaining(deadline)?;
                // Null callback/context means status-only: no scheduling or connection action.
                let connection = owned(unsafe {
                    SCNetworkConnectionCreateWithServiceID(
                        ptr::null(),
                        nativeId.as_concrete_TypeRef(),
                        None,
                        ptr::null_mut(),
                    )
                })?;
                let status = unsafe { SCNetworkConnectionGetStatus(connection.as_CFTypeRef()) };
                if status == -1 {
                    return Err(failure());
                }
                Some(status)
            } else {
                None
            };
            result.services.push(record(id, kind, enabled, status)?);
        }
        remaining(deadline)?;
        Ok(result)
    }
    #[cfg(feature = "vpnControl")]
    #[allow(non_camel_case_types)]
    pub(crate) struct pppStop {
        connection: CFType,
    }
    #[cfg(feature = "vpnControl")]
    impl pppStop {
        pub(crate) fn status(&self, deadline: Instant) -> io::Result<i32> {
            remaining(deadline)?;
            let status = unsafe { SCNetworkConnectionGetStatus(self.connection.as_CFTypeRef()) };
            if status == -1 {
                return Err(failure());
            }
            remaining(deadline)?;
            Ok(status)
        }
    }
    #[cfg(feature = "vpnControl")]
    fn prepareStop(
        deadline: Instant,
        target: &crate::control::vpn::macosPppTarget,
    ) -> io::Result<pppStop> {
        remaining(deadline)?;
        let name = CFString::new("unifinet");
        let preferences = owned(unsafe {
            SCPreferencesCreate(ptr::null(), name.as_concrete_TypeRef(), ptr::null())
        })?;
        remaining(deadline)?;
        let requestedId = CFString::new(&target.nativeServiceId);
        let service = owned(
            unsafe {
                SCNetworkServiceCopy(
                    preferences.as_CFTypeRef(),
                    requestedId.as_concrete_TypeRef(),
                )
            }
            .cast(),
        )?;
        if service.type_of() != unsafe { SCNetworkServiceGetTypeID() } {
            return Err(invalid());
        }
        let interface = unsafe { SCNetworkServiceGetInterface(service.as_CFTypeRef()) };
        if interface.is_null() {
            return Err(failure());
        }
        let interface = unsafe { CFType::wrap_under_get_rule(interface) };
        if interface.type_of() != unsafe { SCNetworkInterfaceGetTypeID() } {
            return Err(invalid());
        }
        let mut budget = 384;
        let (kind, _) = text(
            unsafe { SCNetworkInterfaceGetInterfaceType(interface.as_CFTypeRef()) },
            128,
            &mut budget,
        )?;
        if kind != unsafe { CFString::wrap_under_get_rule(kSCNetworkInterfaceTypePPP) } {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Only configured PPP service stop is supported",
            ));
        }
        let (serviceId, id) = text(
            unsafe { SCNetworkServiceGetServiceID(service.as_CFTypeRef()) },
            256,
            &mut budget,
        )?;
        if id != target.nativeServiceId {
            return Err(invalid());
        }
        remaining(deadline)?;
        let connection = owned(unsafe {
            SCNetworkConnectionCreateWithServiceID(
                ptr::null(),
                serviceId.as_concrete_TypeRef(),
                None,
                ptr::null_mut(),
            )
        })?;
        if connection.type_of() != unsafe { SCNetworkConnectionGetTypeID() } {
            return Err(invalid());
        }
        let ready = pppStop { connection };
        ready.status(deadline)?;
        Ok(ready)
    }
    #[cfg(feature = "vpnControl")]
    pub(crate) fn beginStop(
        deadline: Instant,
        target: &crate::control::vpn::macosPppTarget,
    ) -> io::Result<(pppStop, bool)> {
        super::submitStop(
            deadline,
            || prepareStop(deadline, target),
            |connection, force| {
                if unsafe {
                    SCNetworkConnectionStop(connection.connection.as_CFTypeRef(), u8::from(force))
                } == 0
                {
                    Err(failure())
                } else {
                    Ok(())
                }
            },
            target.forceDisconnect,
        )
    }
    #[cfg(test)]
    #[test]
    #[ignore = "explicit read-only native macOS PPP/IPSec service inventory"]
    fn nativeServiceInventory() {
        let snapshot =
            crate::system::vpn::listMacosConnectionServices(std::time::Duration::from_secs(5), 128)
                .unwrap();
        assert!(snapshot.services.len() <= 128);
        println!(
            "native configured PPP/IPSec services={} truncated={}",
            snapshot.services.len(),
            snapshot.truncated
        );
    }
}
#[cfg(target_os = "macos")]
pub(crate) use native::read;
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn unknownStatusMissingStatusAndPrivateIdStayDistinct() {
        let ppp = record("private-service".into(), "PPP".into(), false, Some(123)).unwrap();
        assert_eq!(ppp.nativeConnectionStatus, Some(123));
        assert!(!ppp.reportedEnabled);
        assert!(!format!("{ppp:?}").contains("private-service"));
        let ipsec = record("service".into(), "IPSec".into(), true, None).unwrap();
        assert_eq!(ipsec.nativeConnectionStatus, None);
        assert!(record("service".into(), "PPP".into(), true, Some(-1)).is_err());
        for kind in ["".into(), "PPP\n".into(), "a".repeat(129)] {
            assert!(record("service".into(), kind, true, None).is_err());
        }
        assert!(record("🛰".repeat(128), "PPP".into(), true, Some(4)).is_ok());
        for id in ["".into(), "id\n".into(), "a".repeat(257)] {
            assert!(record(id, "PPP".into(), true, Some(0)).is_err());
        }
    }
}

#[cfg(all(target_os = "macos", feature = "vpnControl"))]
pub(crate) use native::{beginStop, pppStop};
#[cfg(feature = "vpnControl")]
#[allow(non_camel_case_types)]
fn submitStop<connectionType>(
    deadline: std::time::Instant,
    prepare: impl FnOnce() -> io::Result<connectionType>,
    stop: impl FnOnce(&connectionType, bool) -> io::Result<()>,
    force: bool,
) -> io::Result<(connectionType, bool)> {
    use crate::control::vpn::stopFailure;
    crate::system::timeout::remaining(deadline)
        .map_err(|error| stopFailure(deadline, error, false))?;
    let connection = prepare().map_err(|error| stopFailure(deadline, error, false))?;
    crate::system::timeout::remaining(deadline)
        .map_err(|error| stopFailure(deadline, error, false))?;
    stop(&connection, force).map_err(|error| stopFailure(deadline, error, true))?;
    Ok((connection, std::time::Instant::now() >= deadline))
}
#[cfg(all(test, feature = "vpnControl"))]
mod stopChecks {
    use super::*;
    use crate::{control::vpn::macosPppStopError, system::vpn::macosServiceQueryError};
    use std::{
        cell::Cell,
        rc::Rc,
        time::{Duration, Instant},
    };
    fn error() -> io::Error {
        io::Error::other(macosServiceQueryError { nativeCode: 1003 })
    }
    #[test]
    fn stopFailuresKeepPhaseNativeCodeAndExplicitForce() {
        let end = Instant::now() + Duration::from_secs(2);
        let failure = submitStop::<u8>(
            end,
            || Err(error()),
            |_, _| panic!("Failed preparation must not stop"),
            false,
        )
        .unwrap_err();
        let detail = failure
            .get_ref()
            .unwrap()
            .downcast_ref::<macosPppStopError>()
            .unwrap();
        assert!(!detail.submissionAttempted);
        assert_eq!(detail.nativeCode, Some(1003));
        let failure = submitStop(
            end,
            || Ok(7),
            |connection, force| {
                assert_eq!(*connection, 7);
                assert!(force);
                Err(error())
            },
            true,
        )
        .unwrap_err();
        let detail = failure
            .get_ref()
            .unwrap()
            .downcast_ref::<macosPppStopError>()
            .unwrap();
        assert!(detail.submissionAttempted);
        assert!(!detail.nativeAcknowledged);
        assert_eq!(detail.nativeCode, Some(1003));
        let expired = crate::control::vpn::stopFailure(Instant::now(), error(), true);
        assert_eq!(expired.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            expired
                .get_ref()
                .unwrap()
                .downcast_ref::<macosPppStopError>()
                .unwrap()
                .nativeCode,
            Some(1003)
        );
        submitStop(
            end,
            || Ok(7),
            |_, force| {
                assert!(!force);
                Ok(())
            },
            false,
        )
        .unwrap();
    }
    #[test]
    fn lateAcceptedStopRetainsStatusResource() {
        #[allow(non_camel_case_types)]
        struct resource(Rc<Cell<bool>>);
        impl Drop for resource {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }
        let dropped = Rc::new(Cell::new(false));
        let end = Instant::now() + Duration::from_secs(1);
        let (retained, late) = submitStop(
            end,
            || Ok(resource(dropped.clone())),
            |_, _| {
                std::thread::sleep(
                    end.saturating_duration_since(Instant::now()) + Duration::from_millis(1),
                );
                Ok(())
            },
            false,
        )
        .unwrap();
        assert!(late);
        assert!(!dropped.get());
        drop(retained);
        assert!(dropped.get());
    }
}
