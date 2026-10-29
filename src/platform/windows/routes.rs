//! IP Helper route table, with route metric offsets kept distinct from interface metrics.
#![allow(non_snake_case)]
use crate::system::routes::{routeGateway, routeNextHop, routePrefix, routeRecord};
use std::io;
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn record(
    destination: routePrefix,
    interfaceIndex: u32,
    gateway: Option<routeGateway>,
    metric: u32,
    protocol: u32,
) -> io::Result<routeRecord> {
    if interfaceIndex == 0 {
        return Err(invalid("Zero native route interface"));
    }
    Ok(routeRecord {
        destination,
        source: None,
        preferredSource: None,
        tableId: None,
        metric: Some(metric),
        nativeKind: None,
        nativeProtocol: Some(protocol),
        nativeScope: None,
        nativeFlags: None,
        typeOfService: None,
        nextHopId: None,
        directNextHop: Some(routeNextHop {
            interfaceIndex: Some(interfaceIndex),
            gateway,
            weight: None,
            nativeHops: None,
            nativeFlags: None,
            unhandledAttributes: Vec::new(),
        }),
        nextHops: Vec::new(),
        unhandledAttributes: Vec::new(),
    })
}
#[cfg(target_os = "windows")]
mod native {
    use super::*;
    use crate::system::{
        addressFamily,
        routes::{checkPrefix, routeSnapshot},
        timeout::remaining,
    };
    use std::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        time::Instant,
    };
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::{
            FreeMibTable, GetBestInterfaceEx, GetBestRoute2, GetIpForwardTable2,
            MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
        },
        Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET},
    };
    #[allow(non_camel_case_types)]
    struct ownedTable(*mut MIB_IPFORWARD_TABLE2);
    impl Drop for ownedTable {
        fn drop(&mut self) {
            unsafe {
                FreeMibTable(self.0.cast());
            }
        }
    }
    fn address(value: &SOCKADDR_INET, family: addressFamily) -> io::Result<(IpAddr, Option<u32>)> {
        match (family, unsafe { value.si_family }) {
            (addressFamily::ipv4, AF_INET) => Ok((
                Ipv4Addr::from(unsafe { value.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes()).into(),
                None,
            )),
            (addressFamily::ipv6, AF_INET6) => Ok((
                Ipv6Addr::from(unsafe { value.Ipv6.sin6_addr.u.Byte }).into(),
                Some(unsafe { value.Ipv6.Anonymous.sin6_scope_id }),
            )),
            _ => Err(invalid("Native route address family mismatch")),
        }
    }
    fn translate(row: &MIB_IPFORWARD_ROW2, family: addressFamily) -> io::Result<routeRecord> {
        let (destination, scope) = address(&row.DestinationPrefix.Prefix, family)?;
        let mut prefix = checkPrefix(destination, row.DestinationPrefix.PrefixLength)?;
        prefix.scopeId = scope;
        let (gateway, scopeId) = address(&row.NextHop, family)?;
        let gateway = (!gateway.is_unspecified()).then_some(routeGateway {
            address: gateway,
            scopeId,
        });
        record(
            prefix,
            row.InterfaceIndex,
            gateway,
            row.Metric,
            row.Protocol as u32,
        )
    }

    fn nativeDestination(destination: IpAddr) -> SOCKADDR_INET {
        let mut value = SOCKADDR_INET::default();
        match destination {
            IpAddr::V4(address) => {
                value.Ipv4.sin_family = AF_INET;
                value.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(address.octets());
            }
            IpAddr::V6(address) => {
                value.Ipv6.sin6_family = AF_INET6;
                value.Ipv6.sin6_addr.u.Byte = address.octets();
            }
        }
        value
    }
    fn lookupResult(
        destination: IpAddr,
        index: u32,
        row: &MIB_IPFORWARD_ROW2,
        source: &SOCKADDR_INET,
    ) -> io::Result<crate::system::routes::routeLookup> {
        if index == 0 || row.InterfaceIndex != index {
            return Err(invalid(
                "Native best route conflicts with selected interface",
            ));
        }
        let family = if destination.is_ipv4() {
            addressFamily::ipv4
        } else {
            addressFamily::ipv6
        };
        let route = translate(row, family)?;
        let (sourceAddress, scopeId) = address(source, family)?;
        if sourceAddress.is_unspecified() {
            return Err(invalid("Native best source is unspecified"));
        }
        Ok(crate::system::routes::routeLookup {
            provider: "windowsIpHelperRouteLookup",
            destination,
            selectedSource: Some(routeGateway {
                address: sourceAddress,
                scopeId,
            }),
            route,
        })
    }
    pub(crate) fn lookupRoute(
        destination: IpAddr,
        interfaceIndex: Option<u32>,
        sourceAddress: Option<IpAddr>,
        deadline: Instant,
    ) -> io::Result<crate::system::routes::routeLookup> {
        if sourceAddress.is_some() && interfaceIndex.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Windows source lookup requires an explicit interface",
            ));
        }
        let requestedSource = sourceAddress.map(nativeDestination);
        remaining(deadline)?;
        let destinationAddress = nativeDestination(destination);
        let index = match interfaceIndex {
            Some(index) => index,
            None => {
                let mut index = 0;
                let status = unsafe {
                    GetBestInterfaceEx(
                        (&destinationAddress as *const SOCKADDR_INET).cast(),
                        &mut index,
                    )
                };
                if status != 0 {
                    return Err(io::Error::from_raw_os_error(status as i32));
                }
                index
            }
        };
        if index == 0 {
            return Err(invalid("Native best interface is zero"));
        }
        remaining(deadline)?;
        let mut row = MIB_IPFORWARD_ROW2::default();
        let mut source = SOCKADDR_INET::default();
        let status = unsafe {
            GetBestRoute2(
                std::ptr::null(),
                index,
                requestedSource
                    .as_ref()
                    .map_or(std::ptr::null(), |source| source as *const _),
                &destinationAddress,
                0,
                &mut row,
                &mut source,
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        remaining(deadline)?;
        lookupResult(destination, index, &row, &source)
    }
    pub(crate) fn listRoutes(
        family: addressFamily,
        deadline: Instant,
        limit: usize,
    ) -> io::Result<routeSnapshot> {
        remaining(deadline)?;
        let mut pointer = std::ptr::null_mut();
        let status = unsafe {
            GetIpForwardTable2(
                if family == addressFamily::ipv4 {
                    AF_INET
                } else {
                    AF_INET6
                },
                &mut pointer,
            )
        };
        let mut result = routeSnapshot {
            provider: "windowsIpHelperRoutes",
            family,
            records: Vec::new(),
            truncated: false,
        };
        if status == 1168 {
            remaining(deadline)?;
            return Ok(result);
        } // Documented ERROR_NOT_FOUND: no entries for this family.
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        if pointer.is_null() {
            return Err(invalid("Native route table is null"));
        }
        let table = ownedTable(pointer);
        remaining(deadline)?;
        let count = unsafe { (*table.0).NumEntries } as usize;
        if count > 1_048_576 {
            return Err(invalid("Native route table exceeds scan bound"));
        }
        if count == 0 {
            return Ok(result);
        }
        let offset = std::mem::offset_of!(MIB_IPFORWARD_TABLE2, Table);
        count
            .checked_mul(std::mem::size_of::<MIB_IPFORWARD_ROW2>())
            .and_then(|bytes| bytes.checked_add(offset))
            .filter(|bytes| *bytes <= isize::MAX as usize)
            .ok_or_else(|| invalid("Native route table size overflow"))?;
        let rows = unsafe {
            table
                .0
                .cast::<u8>()
                .add(offset)
                .cast::<MIB_IPFORWARD_ROW2>()
        };
        result.truncated = count > limit;
        for index in 0..count.min(limit) {
            remaining(deadline)?;
            result
                .records
                .push(translate(&unsafe { rows.add(index).read() }, family)?);
        }
        remaining(deadline)?;
        Ok(result)
    }
    #[cfg(test)]
    mod checks {
        use super::*;
        #[test]
        fn lookupAddressAndSourceScopeValidation() {
            for destination in [
                "127.0.0.1".parse::<IpAddr>().unwrap(),
                "fe80::1".parse().unwrap(),
            ] {
                let family = if destination.is_ipv4() {
                    addressFamily::ipv4
                } else {
                    addressFamily::ipv6
                };
                let native = nativeDestination(destination);
                assert_eq!(address(&native, family).unwrap().0, destination);
                let mut row = MIB_IPFORWARD_ROW2::default();
                row.InterfaceIndex = 7;
                row.DestinationPrefix.Prefix = nativeDestination(destination);
                row.DestinationPrefix.PrefixLength = if destination.is_ipv4() { 32 } else { 128 };
                row.NextHop = nativeDestination(
                    if destination.is_ipv4() {
                        "0.0.0.0"
                    } else {
                        "::"
                    }
                    .parse()
                    .unwrap(),
                );
                let mut source = nativeDestination(destination);
                if destination.is_ipv6() {
                    source.Ipv6.Anonymous.sin6_scope_id = 7;
                }
                let value = lookupResult(destination, 7, &row, &source).unwrap();
                assert_eq!(
                    value.selectedSource.unwrap().scopeId,
                    if destination.is_ipv6() { Some(7) } else { None }
                );
                assert!(lookupResult(destination, 8, &row, &source).is_err());
                let wrong = nativeDestination(
                    if destination.is_ipv4() {
                        "::1"
                    } else {
                        "127.0.0.1"
                    }
                    .parse()
                    .unwrap(),
                );
                assert!(lookupResult(destination, 7, &row, &wrong).is_err());
                let unspecified = nativeDestination(
                    if destination.is_ipv4() {
                        "0.0.0.0"
                    } else {
                        "::"
                    }
                    .parse()
                    .unwrap(),
                );
                assert!(lookupResult(destination, 7, &row, &unspecified).is_err());
            }
        }

        #[test]
        fn nativePrefixScopeAndOnLinkGateway() {
            let mut row = MIB_IPFORWARD_ROW2::default();
            row.InterfaceIndex = 7;
            row.DestinationPrefix.Prefix.Ipv6.sin6_family = AF_INET6;
            row.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte =
                "fe80::".parse::<Ipv6Addr>().unwrap().octets();
            row.DestinationPrefix.Prefix.Ipv6.Anonymous.sin6_scope_id = 7;
            row.DestinationPrefix.PrefixLength = 64;
            row.NextHop.Ipv6.sin6_family = AF_INET6;
            let result = translate(&row, addressFamily::ipv6).unwrap();
            assert_eq!(result.destination.scopeId, Some(7));
            assert_eq!(result.directNextHop.unwrap().gateway, None);
            row.DestinationPrefix.PrefixLength = 129;
            assert!(translate(&row, addressFamily::ipv6).is_err());
            assert!(translate(&row, addressFamily::ipv4).is_err());
        }
    }
}
#[cfg(target_os = "windows")]
pub(crate) use native::{listRoutes, lookupRoute};
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn providerUnknownsAndMetricSentinelStayVisible() {
        let prefix = routePrefix {
            address: "0.0.0.0".parse().unwrap(),
            prefixLength: 0,
            scopeId: None,
        };
        let value = record(prefix.clone(), 7, None, u32::MAX, 999).unwrap();
        assert_eq!(value.metric, Some(u32::MAX));
        assert_eq!(value.nativeProtocol, Some(999));
        assert_eq!(value.tableId, None);
        assert_eq!(value.nativeKind, None);
        assert_eq!(value.directNextHop.unwrap().weight, None);
        assert!(record(prefix, 0, None, 0, 0).is_err());
    }
}
