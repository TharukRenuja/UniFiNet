//! Explicit native route keys, without persistence, replacement or route ownership inference.
#![allow(non_snake_case)]
use crate::{
    control::{
        finishChange,
        routes::{routeAction, routeChangeContext, routeSpec},
    },
    system::timeout::remaining,
};
use std::{
    io,
    mem::MaybeUninit,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr,
    time::Instant,
};
use windows_sys::Win32::{
    NetworkManagement::{
        IpHelper::{
            ConvertInterfaceLuidToIndex, CreateIpForwardEntry2, DeleteIpForwardEntry2,
            InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{AF_INET, AF_INET6, MIB_IPPROTO_NETMGMT, SOCKADDR_INET},
};
fn address(value: IpAddr, index: u32) -> SOCKADDR_INET {
    let mut result = SOCKADDR_INET::default();
    match value {
        IpAddr::V4(value) => {
            result.Ipv4.sin_family = AF_INET;
            result.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(value.octets());
        }
        IpAddr::V6(value) => {
            result.Ipv6.sin6_family = AF_INET6;
            result.Ipv6.sin6_addr.u.Byte = value.octets();
            if value.is_unicast_link_local() {
                result.Ipv6.Anonymous.sin6_scope_id = index;
            }
        }
    }
    result
}
// Native storage must remain live/initialized; avoid materializing native BOOLEAN fields.
unsafe fn fillRow(row: *mut MIB_IPFORWARD_ROW2, index: u32, route: &routeSpec) -> io::Result<()> {
    let routeChangeContext::windows {
        interfaceLuid,
        metric,
    } = route.context
    else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows route context required",
        ));
    };
    let nextHop = route.nextHop.unwrap_or(if route.destination.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    });
    unsafe {
        ptr::addr_of_mut!((*row).InterfaceLuid.Value).write(interfaceLuid);
        ptr::addr_of_mut!((*row).InterfaceIndex).write(index);
        ptr::addr_of_mut!((*row).DestinationPrefix.Prefix).write(address(route.destination, index));
        ptr::addr_of_mut!((*row).DestinationPrefix.PrefixLength).write(route.prefixLength);
        ptr::addr_of_mut!((*row).NextHop).write(address(nextHop, index));
        ptr::addr_of_mut!((*row).SitePrefixLength).write(0);
        ptr::addr_of_mut!((*row).Metric).write(metric);
        ptr::addr_of_mut!((*row).Protocol).write(MIB_IPPROTO_NETMGMT);
    }
    Ok(())
}
pub(crate) fn changeRoute(
    deadline: Instant,
    route: &routeSpec,
    action: routeAction,
) -> io::Result<()> {
    let mut attempted = false;
    let mut acknowledged = false;
    let result = (|| {
        let routeChangeContext::windows { interfaceLuid, .. } = route.context else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Windows route context required",
            ));
        };
        remaining(deadline)?;
        let luid = NET_LUID_LH {
            Value: interfaceLuid,
        };
        let mut index = 0;
        let status = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        if index == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Native route interface index is zero",
            ));
        }
        let mut storage = MaybeUninit::<MIB_IPFORWARD_ROW2>::zeroed();
        let row = storage.as_mut_ptr();
        unsafe {
            InitializeIpForwardEntry(row);
            fillRow(row, index, route)?;
        }
        remaining(deadline)?;
        attempted = true;
        let status = unsafe {
            match action {
                routeAction::add => CreateIpForwardEntry2(row),
                routeAction::delete => DeleteIpForwardEntry2(row),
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
    fn prefixNextHopAndLinkLocalZoneUseNativeKeys() {
        for (destination, gateway) in [("198.51.100.0", None), ("2001:db8::", Some("fe80::1"))] {
            let route = routeSpec {
                destination: destination.parse().unwrap(),
                prefixLength: if destination.contains(':') { 64 } else { 24 },
                nextHop: gateway.map(|value| value.parse().unwrap()),
                context: routeChangeContext::windows {
                    interfaceLuid: 41,
                    metric: 73,
                },
            };
            let mut storage = MaybeUninit::<MIB_IPFORWARD_ROW2>::zeroed();
            let row = storage.as_mut_ptr();
            unsafe { fillRow(row, 7, &route) }.unwrap();
            assert_eq!(
                unsafe { ptr::addr_of!((*row).InterfaceLuid.Value).read() },
                41
            );
            assert_eq!(unsafe { ptr::addr_of!((*row).InterfaceIndex).read() }, 7);
            assert_eq!(unsafe { ptr::addr_of!((*row).Metric).read() }, 73);
            assert_eq!(
                unsafe { ptr::addr_of!((*row).DestinationPrefix.PrefixLength).read() },
                route.prefixLength
            );
            assert_eq!(
                unsafe { ptr::addr_of!((*row).Protocol).read() },
                MIB_IPPROTO_NETMGMT
            );
            let hop = unsafe { ptr::addr_of!((*row).NextHop).read() };
            if destination.contains(':') {
                assert_eq!(unsafe { hop.Ipv6.sin6_family }, AF_INET6);
                assert_eq!(unsafe { hop.Ipv6.Anonymous.sin6_scope_id }, 7);
            } else {
                assert_eq!(unsafe { hop.Ipv4.sin_family }, AF_INET);
                assert_eq!(unsafe { hop.Ipv4.sin_addr.S_un.S_addr }, 0);
            }
        }
    }
}
