//! Raw IP Helper interface counters; not application payload accounting.
#![allow(non_snake_case)]
use crate::system::counters::interfaceCounters;
use std::io;
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn record(index: u32, id: u64, values: [u64; 6]) -> io::Result<interfaceCounters> {
    if index == 0 {
        return Err(invalid("Zero native interface index"));
    }
    Ok(interfaceCounters {
        interfaceIndex: index,
        nativeInterfaceId: (id != 0).then_some(id),
        receivedBytes: Some(values[0]),
        sentBytes: Some(values[1]),
        receivedErrors: Some(values[2]),
        sentErrors: Some(values[3]),
        receivedDrops: Some(values[4]),
        sentDrops: Some(values[5]),
        counterBits: Some(64),
        measurementBasis: "windowsIfOctets",
    })
}
#[cfg(target_os = "windows")]
mod native {
    use super::*;
    use crate::system::timeout::remaining;
    use std::time::Instant;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, MIB_IF_ROW2, MIB_IF_TABLE2,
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
    pub(crate) fn listInterfaceCounters(
        deadline: Instant,
        limit: usize,
    ) -> io::Result<(&'static str, Vec<interfaceCounters>, bool)> {
        remaining(deadline)?;
        let mut pointer = std::ptr::null_mut();
        let status = unsafe { GetIfTable2(&mut pointer) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        if pointer.is_null() {
            return Err(invalid("Native interface table is null"));
        }
        let table = ownedTable(pointer);
        remaining(deadline)?;
        let count = unsafe { (*table.0).NumEntries } as usize;
        if count > 1_048_576 {
            return Err(invalid("Native interface table exceeds scan bound"));
        }
        let mut records = Vec::new();
        if count != 0 {
            let offset = std::mem::offset_of!(MIB_IF_TABLE2, Table);
            count
                .checked_mul(std::mem::size_of::<MIB_IF_ROW2>())
                .and_then(|bytes| bytes.checked_add(offset))
                .filter(|bytes| *bytes <= isize::MAX as usize)
                .ok_or_else(|| invalid("Native interface table size overflow"))?;
            let rows = unsafe { table.0.cast::<u8>().add(offset).cast::<MIB_IF_ROW2>() };
            for index in 0..count.min(limit) {
                remaining(deadline)?;
                let row = unsafe { rows.add(index).read() };
                records.push(record(
                    row.InterfaceIndex,
                    unsafe { row.InterfaceLuid.Value },
                    [
                        row.InOctets,
                        row.OutOctets,
                        row.InErrors,
                        row.OutErrors,
                        row.InDiscards,
                        row.OutDiscards,
                    ],
                )?);
            }
        }
        remaining(deadline)?;
        Ok(("windowsIpHelperCounters", records, count > limit))
    }
}
#[cfg(target_os = "windows")]
pub(crate) use native::listInterfaceCounters;
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn nativeWidthsAndZeroAreRetained() {
        let value = record(7, 42, [u64::MAX, 0, 1, 2, 3, 4]).unwrap();
        assert_eq!(value.receivedBytes, Some(u64::MAX));
        assert_eq!(value.sentBytes, Some(0));
        assert_eq!(value.nativeInterfaceId, Some(42));
        assert_eq!(value.receivedDrops, Some(3));
        assert!(record(0, 0, [0; 6]).is_err());
    }
}
