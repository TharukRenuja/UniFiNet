//! Fixed-capacity Windows PID candidates; a full native buffer is incomplete evidence.
#![allow(non_snake_case)]
use crate::system::{
    processes::{finishProcessList, processSnapshot},
    timeout::remaining,
};
use std::{io, time::Instant};
pub(crate) fn listProcesses(deadline: Instant, maxRecords: usize) -> io::Result<processSnapshot> {
    remaining(deadline)?;
    let mut processIds = vec![0u32; maxRecords + 1];
    let capacityBytes = (processIds.len() * size_of::<u32>()) as u32;
    let mut returnedBytes = 0;
    if unsafe {
        windows_sys::Win32::System::ProcessStatus::K32EnumProcesses(
            processIds.as_mut_ptr(),
            capacityBytes,
            &mut returnedBytes,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    remaining(deadline)?;
    if returnedBytes > capacityBytes || returnedBytes % 4 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid native PID inventory length",
        ));
    }
    processIds.truncate(returnedBytes as usize / 4);
    Ok(finishProcessList(
        "windowsEnumProcesses",
        processIds,
        maxRecords,
        returnedBytes == capacityBytes,
    ))
}
