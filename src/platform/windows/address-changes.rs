//! Runtime unicast creation; acknowledgement does not establish DAD completion.
#![allow(non_snake_case)]
use crate::{control::finishChange, system::timeout::remaining};
use std::{io, mem::MaybeUninit, net::IpAddr, ptr, time::Instant};
use windows_sys::Win32::{
    NetworkManagement::{
        IpHelper::{
            ConvertInterfaceLuidToIndex, CreateUnicastIpAddressEntry, DeleteUnicastIpAddressEntry,
            GetUnicastIpAddressEntry, InitializeUnicastIpAddressEntry, MIB_UNICASTIPADDRESS_ROW,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{IpPrefixOriginManual, IpSuffixOriginManual},
};
// Keep native BOOLEAN fields in raw initialized storage; do not materialize the native row.
unsafe fn fillRow(
    row: *mut MIB_UNICASTIPADDRESS_ROW,
    luid: u64,
    index: u32,
    address: IpAddr,
    prefix: u8,
) {
    unsafe {
        ptr::addr_of_mut!((*row).Address).write(super::nativeAddress::address(address, index));
        ptr::addr_of_mut!((*row).InterfaceLuid.Value).write(luid);
        ptr::addr_of_mut!((*row).InterfaceIndex).write(index);
        ptr::addr_of_mut!((*row).PrefixOrigin).write(IpPrefixOriginManual);
        ptr::addr_of_mut!((*row).SuffixOrigin).write(IpSuffixOriginManual);
        ptr::addr_of_mut!((*row).OnLinkPrefixLength).write(prefix);
    }
}
pub(crate) fn addAddress(
    deadline: Instant,
    luid: u64,
    address: IpAddr,
    prefix: u8,
) -> io::Result<()> {
    changeAddress(deadline, luid, address, prefix, false)
}
pub(crate) fn removeAddress(
    deadline: Instant,
    luid: u64,
    address: IpAddr,
    prefix: u8,
) -> io::Result<()> {
    changeAddress(deadline, luid, address, prefix, true)
}
fn removable(
    prefix: u8,
    observedPrefix: u8,
    prefixOrigin: i32,
    suffixOrigin: i32,
    valid: u32,
    preferred: u32,
) -> bool {
    prefix == observedPrefix
        && prefixOrigin == IpPrefixOriginManual
        && suffixOrigin == IpSuffixOriginManual
        && valid == u32::MAX
        && preferred == u32::MAX
}
fn changeAddress(
    deadline: Instant,
    luid: u64,
    address: IpAddr,
    prefix: u8,
    remove: bool,
) -> io::Result<()> {
    let mut attempted = false;
    let mut acknowledged = false;
    let result = (|| {
        remaining(deadline)?;
        let mut index = 0;
        let status =
            unsafe { ConvertInterfaceLuidToIndex(&NET_LUID_LH { Value: luid }, &mut index) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        if index == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Native interface index is zero",
            ));
        }
        let mut storage = MaybeUninit::<MIB_UNICASTIPADDRESS_ROW>::uninit();
        let row = storage.as_mut_ptr();
        unsafe {
            InitializeUnicastIpAddressEntry(row);
            fillRow(row, luid, index, address, prefix);
        }
        if remove {
            let status = unsafe { GetUnicastIpAddressEntry(row) };
            if status != 0 {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
            let matches = unsafe {
                removable(
                    prefix,
                    ptr::addr_of!((*row).OnLinkPrefixLength).read(),
                    ptr::addr_of!((*row).PrefixOrigin).read(),
                    ptr::addr_of!((*row).SuffixOrigin).read(),
                    ptr::addr_of!((*row).ValidLifetime).read(),
                    ptr::addr_of!((*row).PreferredLifetime).read(),
                )
            };
            if !matches {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Native address is not the requested manual infinite-lifetime shape",
                ));
            }
            // Rebuild explicit native keys; preflight cannot prevent a concurrent replacement.
            unsafe {
                InitializeUnicastIpAddressEntry(row);
                fillRow(row, luid, index, address, prefix);
            }
        }
        remaining(deadline)?;
        attempted = true;
        let status = unsafe {
            if remove {
                DeleteUnicastIpAddressEntry(row)
            } else {
                CreateUnicastIpAddressEntry(row)
            }
        };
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
    #[ignore = "explicit dedicated Windows adapter only"]
    fn dedicatedAddressRoundtrip() {
        use crate::control::{
            addresses::{addInterfaceAddress, addressSpec, addressTarget, removeInterfaceAddress},
            networkChangeError,
        };
        use std::time::Duration;
        assert_eq!(
            std::env::var("unifinetAddressProof").as_deref(),
            Ok("dedicated")
        );
        let luid: u64 = std::env::var("unifinetAddressLuid")
            .unwrap()
            .parse()
            .unwrap();
        let address: IpAddr = std::env::var("unifinetAddressValue")
            .unwrap()
            .parse()
            .unwrap();
        let prefix: u8 = std::env::var("unifinetAddressPrefix")
            .unwrap()
            .parse()
            .unwrap();
        let spec = addressSpec {
            target: addressTarget::windows {
                interfaceLuid: luid,
            },
            address,
            prefixLength: prefix,
        };
        let mut index = 0;
        assert_eq!(
            unsafe { ConvertInterfaceLuidToIndex(&NET_LUID_LH { Value: luid }, &mut index) },
            0
        );
        let query = || {
            let mut storage = MaybeUninit::<MIB_UNICASTIPADDRESS_ROW>::uninit();
            let row = storage.as_mut_ptr();
            unsafe {
                InitializeUnicastIpAddressEntry(row);
                fillRow(row, luid, index, address, prefix);
                GetUnicastIpAddressEntry(row)
            }
        };
        assert_eq!(
            query(),
            1168,
            "Address must be absent; refuse pre-existing or unqueryable target"
        );
        if let Err(error) = addInterfaceAddress(Duration::from_secs(5), &spec) {
            eprintln!(
                "Create failed or indeterminate: {:?}; inspect native state manually",
                error
                    .get_ref()
                    .and_then(|value| value.downcast_ref::<networkChangeError>())
            );
            panic!("No blind cleanup after unsuccessful creation");
        }
        let observed = query();
        let duplicate = addInterfaceAddress(Duration::from_secs(5), &spec);
        let wrong = addressSpec {
            prefixLength: if prefix == 0 { 1 } else { prefix - 1 },
            ..spec.clone()
        };
        let refused = removeInterfaceAddress(Duration::from_secs(5), &wrong);
        let cleanup = removeInterfaceAddress(Duration::from_secs(5), &spec);
        if let Err(ref error) = cleanup {
            eprintln!(
                "Cleanup failed or indeterminate: {:?}; inspect native state manually",
                error
                    .get_ref()
                    .and_then(|value| value.downcast_ref::<networkChangeError>())
            );
        }
        cleanup.unwrap();
        assert_eq!(observed, 0);
        let duplicate = duplicate.unwrap_err();
        let detail = duplicate
            .get_ref()
            .unwrap()
            .downcast_ref::<networkChangeError>()
            .unwrap();
        assert!(detail.submissionAttempted);
        assert!(!detail.nativeAcknowledged);
        assert_eq!(detail.nativeOsError, Some(5010));
        let refused = refused.unwrap_err();
        let detail = refused
            .get_ref()
            .unwrap()
            .downcast_ref::<networkChangeError>()
            .unwrap();
        assert!(!detail.submissionAttempted);
        assert_eq!(query(), 1168);
    }
    #[test]
    fn deleteGuardRejectsDifferentAddressPolicy() {
        assert!(removable(
            24,
            24,
            IpPrefixOriginManual,
            IpSuffixOriginManual,
            u32::MAX,
            u32::MAX
        ));
        for (prefix, origin, suffix, valid, preferred) in [
            (25, 1, 1, u32::MAX, u32::MAX),
            (24, 3, 1, u32::MAX, u32::MAX),
            (24, 1, 3, u32::MAX, u32::MAX),
            (24, 1, 1, 3600, 3600),
            (24, 1, 1, u32::MAX, 3600),
        ] {
            assert!(!removable(24, prefix, origin, suffix, valid, preferred));
        }
    }
    #[test]
    fn nativeFieldsAndScopedAddress() {
        for text in ["192.0.2.17", "2001:db8::17", "fe80::17"] {
            let address: IpAddr = text.parse().unwrap();
            let mut storage = MaybeUninit::<MIB_UNICASTIPADDRESS_ROW>::uninit();
            let row = storage.as_mut_ptr();
            unsafe {
                InitializeUnicastIpAddressEntry(row);
                fillRow(row, 27, 19, address, 24);
                assert_eq!(ptr::addr_of!((*row).InterfaceLuid.Value).read(), 27);
                assert_eq!(ptr::addr_of!((*row).InterfaceIndex).read(), 19);
                assert_eq!(ptr::addr_of!((*row).OnLinkPrefixLength).read(), 24);
                assert_eq!(ptr::addr_of!((*row).ValidLifetime).read(), u32::MAX);
                assert_eq!(ptr::addr_of!((*row).PreferredLifetime).read(), u32::MAX);
                assert_eq!(
                    ptr::addr_of!((*row).PrefixOrigin).read(),
                    IpPrefixOriginManual
                );
                assert_eq!(
                    ptr::addr_of!((*row).SuffixOrigin).read(),
                    IpSuffixOriginManual
                );
                if text == "fe80::17" {
                    assert_eq!(
                        ptr::addr_of!((*row).Address.Ipv6.Anonymous.sin6_scope_id).read(),
                        19
                    );
                }
            }
        }
    }
}
