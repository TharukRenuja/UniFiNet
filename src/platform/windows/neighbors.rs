//! IP Helper neighbor rows, retaining native cache state instead of inferring device presence.
#![allow(non_snake_case)]
use crate::system::neighbors::{neighborRecord, neighborState};
use std::{io, net::IpAddr};
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn translate(
    address: IpAddr,
    scopeId: Option<u32>,
    interfaceIndex: u32,
    link: &[u8],
    nativeState: u32,
    flags: u8,
) -> io::Result<neighborRecord> {
    if interfaceIndex == 0 || link.len() > 32 {
        return Err(invalid("Invalid native neighbor interface/link address"));
    }
    let state = match nativeState {
        0 => neighborState::unreachable,
        1 => neighborState::incomplete,
        2 => neighborState::probe,
        3 => neighborState::delay,
        4 => neighborState::stale,
        5 => neighborState::reachable,
        6 => neighborState::permanent,
        _ => neighborState::unknown,
    };
    Ok(neighborRecord {
        nativeRouteInterfaceIndex: None,
        interfaceIndex,
        address,
        scopeId,
        linkAddress: (!link.is_empty()).then(|| link.to_vec()),
        state,
        nativeState: Some(nativeState),
        nativeFlags: u32::from(flags),
        isRouter: Some(flags & 1 != 0),
        cacheAges: None,
    })
}
#[cfg(target_os = "windows")]
mod native {
    use super::*;
    use crate::system::{addressFamily, neighbors::neighborSnapshot, timeout::remaining};
    use std::{
        net::{Ipv4Addr, Ipv6Addr},
        time::Instant,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIpNetTable2, MIB_IPNET_ROW2, MIB_IPNET_TABLE2,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    #[allow(non_camel_case_types)]
    struct ownedTable(*mut MIB_IPNET_TABLE2);
    impl Drop for ownedTable {
        fn drop(&mut self) {
            unsafe {
                FreeMibTable(self.0.cast());
            }
        }
    }
    fn translateRow(row: &MIB_IPNET_ROW2, family: addressFamily) -> io::Result<neighborRecord> {
        let nativeFamily = unsafe { row.Address.si_family };
        let (address, scope) = match (family, nativeFamily) {
            (addressFamily::ipv4, AF_INET) => (
                IpAddr::V4(Ipv4Addr::from(
                    unsafe { row.Address.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes(),
                )),
                None,
            ),
            (addressFamily::ipv6, AF_INET6) => (
                IpAddr::V6(Ipv6Addr::from(unsafe { row.Address.Ipv6.sin6_addr.u.Byte })),
                Some(unsafe { row.Address.Ipv6.Anonymous.sin6_scope_id }),
            ),
            _ => return Err(invalid("Native neighbor family mismatch")),
        };
        let length = row.PhysicalAddressLength as usize;
        let link = row
            .PhysicalAddress
            .get(..length)
            .ok_or_else(|| invalid("Native link address exceeds storage"))?;
        translate(
            address,
            scope,
            row.InterfaceIndex,
            link,
            row.State as u32,
            unsafe { row.Anonymous.Flags },
        )
    }
    pub(crate) fn listNeighbors(
        family: addressFamily,
        deadline: Instant,
        limit: usize,
    ) -> io::Result<neighborSnapshot> {
        remaining(deadline)?;
        let mut pointer = std::ptr::null_mut();
        let status = unsafe {
            GetIpNetTable2(
                if family == addressFamily::ipv4 {
                    AF_INET
                } else {
                    AF_INET6
                },
                &mut pointer,
            )
        };
        let mut snapshot = neighborSnapshot {
            provider: "windowsIpHelperNeighbors",
            family,
            records: Vec::new(),
            truncated: false,
        };
        if status == 1168 {
            remaining(deadline)?;
            return Ok(snapshot);
        } // ERROR_NOT_FOUND explicitly means no neighbor entries.
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        if pointer.is_null() {
            return Err(invalid("Native neighbor table is null"));
        }
        let table = ownedTable(pointer);
        remaining(deadline)?;
        let count = unsafe { (*table.0).NumEntries } as usize;
        if count > 1_048_576 {
            return Err(invalid("Native neighbor table exceeds scan bound"));
        }
        if count == 0 {
            return Ok(snapshot);
        }
        let offset = std::mem::offset_of!(MIB_IPNET_TABLE2, Table);
        let rowSize = std::mem::size_of::<MIB_IPNET_ROW2>();
        count
            .checked_mul(rowSize)
            .and_then(|bytes| bytes.checked_add(offset))
            .filter(|bytes| *bytes <= isize::MAX as usize)
            .ok_or_else(|| invalid("Native neighbor table size overflow"))?;
        let rows = unsafe { table.0.cast::<u8>().add(offset).cast::<MIB_IPNET_ROW2>() };
        snapshot.truncated = count > limit;
        for index in 0..count.min(limit) {
            remaining(deadline)?;
            let row = unsafe { rows.add(index).read() };
            snapshot.records.push(translateRow(&row, family)?);
        }
        remaining(deadline)?;
        Ok(snapshot)
    }
    #[cfg(test)]
    mod checks {
        use super::*;
        #[test]
        fn nativeIpv6ScopeAndAddressStorage() {
            let mut row = MIB_IPNET_ROW2::default();
            row.Address.Ipv6.sin6_family = AF_INET6;
            row.Address.Ipv6.sin6_addr.u.Byte = "fe80::1".parse::<Ipv6Addr>().unwrap().octets();
            row.Address.Ipv6.Anonymous.sin6_scope_id = 7;
            row.InterfaceIndex = 7;
            row.State = 5;
            let record = translateRow(&row, addressFamily::ipv6).unwrap();
            assert_eq!(record.scopeId, Some(7));
            assert_eq!(record.address, "fe80::1".parse::<IpAddr>().unwrap());
            row.PhysicalAddressLength = 33;
            assert!(translateRow(&row, addressFamily::ipv6).is_err());
            assert!(translateRow(&row, addressFamily::ipv4).is_err());
        }
    }
}
#[cfg(target_os = "windows")]
pub(crate) use native::listNeighbors;
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn windowsStatesAndUnknownFieldsStayDistinct() {
        let address = "192.0.2.1".parse().unwrap();
        let result = translate(address, None, 7, &[], 0, 1).unwrap();
        assert_eq!(result.state, neighborState::unreachable);
        assert_eq!(result.nativeState, Some(0));
        assert_eq!(result.isRouter, Some(true));
        assert_eq!(result.linkAddress, None);
        let result = translate(address, None, 7, &[1; 8], 99, 0).unwrap();
        assert_eq!(result.nativeState, Some(99));
        assert_eq!(result.state, neighborState::unknown);
        assert_eq!(result.linkAddress.unwrap().len(), 8);
        assert!(translate(address, None, 0, &[], 1, 0).is_err());
        assert!(translate(address, None, 7, &[0; 33], 1, 0).is_err());
    }
}
