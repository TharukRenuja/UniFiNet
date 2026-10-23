//! Raw IF_TYPE and conditional TunnelType, not a VPN detector.
#![allow(non_snake_case)]
use crate::system::links::interfaceKind;
use std::io;
fn record(index: u32, id: u64, nativeType: u32, tunnel: i32) -> io::Result<interfaceKind> {
    if index == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Zero native interface index",
        ));
    }
    Ok(interfaceKind {
        interfaceIndex: index,
        nativeInterfaceId: (id != 0).then_some(id),
        nativeType,
        nativeKind: None,
        nativeTunnelType: (nativeType == 131).then_some(tunnel),
    })
}
#[cfg(windows)]
pub(crate) fn read(
    deadline: std::time::Instant,
    limit: usize,
) -> io::Result<(Vec<interfaceKind>, bool)> {
    use crate::system::timeout::remaining;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, MIB_IF_TABLE2,
    };
    #[allow(non_camel_case_types)]
    struct ownedTable(*mut MIB_IF_TABLE2);
    impl Drop for ownedTable {
        fn drop(&mut self) {
            unsafe {
                FreeMibTable(self.0.cast());
            }
        }
    }
    remaining(deadline)?;
    let mut pointer = std::ptr::null_mut();
    let status = unsafe { GetIfTable2(&mut pointer) };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if pointer.is_null() {
        return Err(io::Error::other("Missing native interface table"));
    }
    let allocation = ownedTable(pointer);
    remaining(deadline)?;
    let count = unsafe { (*pointer).NumEntries } as usize;
    if count > 1_048_576 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Native interface scan limit exceeded",
        ));
    }
    let mut records = Vec::with_capacity(count.min(limit));
    let mut seen = std::collections::HashSet::new();
    if count != 0 {
        let rows = unsafe {
            std::ptr::addr_of!((*pointer).Table)
                .cast::<windows_sys::Win32::NetworkManagement::IpHelper::MIB_IF_ROW2>()
        };
        for index in 0..count.min(limit) {
            remaining(deadline)?;
            let row = unsafe { rows.add(index).read() };
            if !seen.insert(row.InterfaceIndex) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Duplicate native interface index",
                ));
            }
            records.push(record(
                row.InterfaceIndex,
                unsafe { row.InterfaceLuid.Value },
                row.Type,
                row.TunnelType,
            )?);
        }
    }
    remaining(deadline)?;
    drop(allocation);
    Ok((records, count > limit))
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn rawTypesAndConditionalEncapsulationStayDistinct() {
        let tunnel = record(7, 42, 131, 12345).unwrap();
        assert_eq!(tunnel.nativeTunnelType, Some(12345));
        assert_eq!(tunnel.nativeInterfaceId, Some(42));
        let unknown = record(7, 0, 999, 12345).unwrap();
        assert_eq!(unknown.nativeType, 999);
        assert_eq!(unknown.nativeTunnelType, None);
        assert_eq!(unknown.nativeKind, None);
        assert!(record(0, 0, 1, 0).is_err());
    }
    #[cfg(windows)]
    #[test]
    #[ignore = "explicit read-only native interface-kind inventory"]
    fn nativeKinds() {
        let snapshot =
            crate::system::links::listInterfaceKinds(std::time::Duration::from_secs(3), 128)
                .unwrap();
        assert!(snapshot.records.len() <= 128);
        assert!(snapshot.records.iter().all(|row| row.interfaceIndex != 0));
        println!(
            "native kind records={} truncated={}",
            snapshot.records.len(),
            snapshot.truncated
        );
    }
}
