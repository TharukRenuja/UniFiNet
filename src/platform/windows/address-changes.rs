//! Runtime unicast creation; acknowledgement does not establish DAD completion.
#![allow(non_snake_case)]
use crate::{control::finishChange, system::timeout::remaining};
use std::{io, mem::MaybeUninit, net::IpAddr, ptr, time::Instant};
use windows_sys::Win32::{
    NetworkManagement::{
        IpHelper::{
            ConvertInterfaceLuidToIndex, CreateUnicastIpAddressEntry,
            InitializeUnicastIpAddressEntry, MIB_UNICASTIPADDRESS_ROW,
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
        remaining(deadline)?;
        attempted = true;
        let status = unsafe { CreateUnicastIpAddressEntry(row) };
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
