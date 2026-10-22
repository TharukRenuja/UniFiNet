//! Native MTU row update and administrative state setter; distinct native scopes.
#![allow(non_snake_case)]
use crate::{
    control::interfaces::finishInterfaceChange,
    system::{addressFamily, timeout::remaining},
};
use std::{io, mem::MaybeUninit, ptr, time::Instant};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{GetIpInterfaceEntry, MIB_IPINTERFACE_ROW, SetIpInterfaceEntry},
    Networking::WinSock::{AF_INET, AF_INET6},
};
pub(crate) fn setMtu(
    deadline: Instant,
    luid: u64,
    family: addressFamily,
    mtu: u32,
) -> io::Result<()> {
    let mut attempted = false;
    let mut acknowledged = false;
    let result = (|| {
        remaining(deadline)?;
        // Do not materialize SDK BOOLEAN fields as Rust bools; preserve their native bytes.
        let mut storage = MaybeUninit::<MIB_IPINTERFACE_ROW>::zeroed();
        let row = storage.as_mut_ptr();
        let nativeFamily = match family {
            addressFamily::ipv4 => AF_INET,
            addressFamily::ipv6 => AF_INET6,
        };
        unsafe {
            ptr::addr_of_mut!((*row).Family).write(nativeFamily);
            ptr::addr_of_mut!((*row).InterfaceLuid.Value).write(luid);
        }
        let status = unsafe { GetIpInterfaceEntry(row) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        unsafe {
            prepareRow(row, luid, family, mtu)?;
        }
        remaining(deadline)?;
        attempted = true;
        let status = unsafe { SetIpInterfaceEntry(row) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        acknowledged = true;
        remaining(deadline)?;
        Ok(())
    })();
    finishInterfaceChange(deadline, result, attempted, acknowledged)
}

// Row points to the live, initialized native output allocation; no Rust bool reads.
unsafe fn prepareRow(
    row: *mut MIB_IPINTERFACE_ROW,
    luid: u64,
    family: addressFamily,
    mtu: u32,
) -> io::Result<()> {
    if unsafe { ptr::addr_of!((*row).Family).read() }
        != match family {
            addressFamily::ipv4 => AF_INET,
            addressFamily::ipv6 => AF_INET6,
        }
        || unsafe { ptr::addr_of!((*row).InterfaceLuid.Value).read() } != luid
        || unsafe { ptr::addr_of!((*row).InterfaceIndex).read() } == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Native MTU row identity mismatch",
        ));
    }
    unsafe {
        ptr::addr_of_mut!((*row).NlMtu).write(mtu);
        if family == addressFamily::ipv4 {
            ptr::addr_of_mut!((*row).SitePrefixLength).write(0);
        }
    }
    Ok(())
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn onlyRequestedNativeFieldsArePatched() {
        use std::mem::{offset_of, size_of};
        for family in [addressFamily::ipv4, addressFamily::ipv6] {
            let mut storage = MaybeUninit::<MIB_IPINTERFACE_ROW>::zeroed();
            let row = storage.as_mut_ptr();
            unsafe {
                ptr::addr_of_mut!((*row).Family).write(if family == addressFamily::ipv4 {
                    AF_INET
                } else {
                    AF_INET6
                });
                ptr::addr_of_mut!((*row).InterfaceLuid.Value).write(41);
                ptr::addr_of_mut!((*row).InterfaceIndex).write(7);
                ptr::addr_of_mut!((*row).Metric).write(73);
                ptr::addr_of_mut!((*row).SitePrefixLength).write(64);
                ptr::addr_of_mut!((*row).ForwardingEnabled)
                    .cast::<u8>()
                    .write(0x7f);
            }
            let before = unsafe {
                std::slice::from_raw_parts(row.cast::<u8>(), size_of::<MIB_IPINTERFACE_ROW>())
            }
            .to_vec();
            unsafe { prepareRow(row, 41, family, 1400) }.unwrap();
            let after = unsafe {
                std::slice::from_raw_parts(row.cast::<u8>(), size_of::<MIB_IPINTERFACE_ROW>())
            };
            for index in 0..before.len() {
                if (offset_of!(MIB_IPINTERFACE_ROW, NlMtu)
                    ..offset_of!(MIB_IPINTERFACE_ROW, NlMtu) + 4)
                    .contains(&index)
                    || family == addressFamily::ipv4
                        && (offset_of!(MIB_IPINTERFACE_ROW, SitePrefixLength)
                            ..offset_of!(MIB_IPINTERFACE_ROW, SitePrefixLength) + 4)
                            .contains(&index)
                {
                    continue;
                }
                assert_eq!(after[index], before[index]);
            }
            assert_eq!(unsafe { ptr::addr_of!((*row).NlMtu).read() }, 1400);
            assert!(unsafe { prepareRow(row, 42, family, 1400) }.is_err());
        }
    }
}

fn adminRow(
    index: u32,
    enabled: bool,
) -> windows_sys::Win32::NetworkManagement::IpHelper::MIB_IFROW {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        MIB_IF_ADMIN_STATUS_DOWN, MIB_IF_ADMIN_STATUS_UP, MIB_IFROW,
    };
    let mut row = MIB_IFROW::default();
    row.dwIndex = index;
    row.dwAdminStatus = if enabled {
        MIB_IF_ADMIN_STATUS_UP
    } else {
        MIB_IF_ADMIN_STATUS_DOWN
    };
    row
}
pub(crate) fn setAdminState(deadline: Instant, index: u32, enabled: bool) -> io::Result<()> {
    let mut attempted = false;
    let mut acknowledged = false;
    let result = (|| {
        let row = adminRow(index, enabled);
        remaining(deadline)?;
        attempted = true;
        let status = unsafe { windows_sys::Win32::NetworkManagement::IpHelper::SetIfEntry(&row) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        acknowledged = true;
        Ok(())
    })();
    finishInterfaceChange(deadline, result, attempted, acknowledged)
}
#[cfg(test)]
mod adminChecks {
    use super::*;
    #[test]
    fn administrativeMappingUsesNativeUpDownOnly() {
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            MIB_IF_ADMIN_STATUS_DOWN, MIB_IF_ADMIN_STATUS_UP,
        };
        for (enabled, expected) in [
            (true, MIB_IF_ADMIN_STATUS_UP),
            (false, MIB_IF_ADMIN_STATUS_DOWN),
        ] {
            let row = adminRow(7, enabled);
            assert_eq!(row.dwIndex, 7);
            assert_eq!(row.dwAdminStatus, expected);
            assert_eq!(row.dwMtu, 0);
            assert_eq!(row.dwPhysAddrLen, 0);
            assert_eq!(row.dwDescrLen, 0);
        }
    }
}
