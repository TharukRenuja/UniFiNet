//! Minimal version1 static server update; dynamically detect optional native export.
#![allow(non_snake_case)]
use crate::{
    control::{
        dns::{windowsDnsFamily, windowsDnsRequest},
        finishChange,
    },
    system::timeout::remaining,
};
use std::{io, time::Instant};
use windows_sys::Win32::{
    NetworkManagement::{
        IpHelper::{
            ConvertInterfaceLuidToGuid, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1,
            DNS_SETTING_IPV6, DNS_SETTING_NAMESERVER,
        },
        Ndis::NET_LUID_LH,
    },
    System::LibraryLoader::{GetModuleHandleW, GetProcAddress},
};
// Caller retains the UTF16 storage throughout the native call.
fn settings(text: &mut [u16], family: windowsDnsFamily) -> DNS_INTERFACE_SETTINGS {
    let mut row = DNS_INTERFACE_SETTINGS::default();
    row.Version = DNS_INTERFACE_SETTINGS_VERSION1;
    row.Flags = u64::from(
        DNS_SETTING_NAMESERVER
            | if family == windowsDnsFamily::ipv6 {
                DNS_SETTING_IPV6
            } else {
                0
            },
    );
    row.NameServer = text.as_mut_ptr();
    row
}
pub(crate) fn setServers(deadline: Instant, request: &windowsDnsRequest) -> io::Result<()> {
    let mut attempted = false;
    let mut acknowledged = false;
    let result = (|| {
        remaining(deadline)?;
        let module = unsafe { GetModuleHandleW(windows_sys::w!("iphlpapi.dll")) };
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }
        let function =
            unsafe { GetProcAddress(module, c"SetInterfaceDnsSettings".as_ptr().cast()) }
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::Unsupported, "Native DNS setter unavailable")
                })?;
        let setter: unsafe extern "system" fn(
            windows_sys::core::GUID,
            *const DNS_INTERFACE_SETTINGS,
        ) -> u32 = unsafe { std::mem::transmute(function) };
        let mut guid = windows_sys::core::GUID::default();
        let status = unsafe {
            ConvertInterfaceLuidToGuid(
                &NET_LUID_LH {
                    Value: request.interfaceLuid,
                },
                &mut guid,
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let mut text: Vec<u16> = request
            .servers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let settings = settings(&mut text, request.family);
        remaining(deadline)?;
        attempted = true;
        let status = unsafe { setter(guid, &settings) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        acknowledged = true;
        Ok(())
    })();
    finishChange(deadline, result, attempted, acknowledged)
}

#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn selectedFieldsOnly() {
        for family in [windowsDnsFamily::ipv4, windowsDnsFamily::ipv6] {
            let mut text = vec![49u16, 0];
            let row = settings(&mut text, family);
            assert_eq!(row.Version, 1);
            assert_eq!(
                row.Flags,
                if family == windowsDnsFamily::ipv4 {
                    2
                } else {
                    3
                }
            );
            assert_eq!(row.NameServer, text.as_mut_ptr());
            assert!(
                row.Domain.is_null() && row.SearchList.is_null() && row.ProfileNameServer.is_null()
            );
            assert_eq!(
                (
                    row.RegistrationEnabled,
                    row.RegisterAdapterName,
                    row.EnableLLMNR,
                    row.QueryAdapterName
                ),
                (0, 0, 0, 0)
            );
        }
    }
}
