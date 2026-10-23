//! libproc PID candidates. Apple labels these interfaces private and subject to change.
#![allow(non_snake_case)]
use crate::system::{
    processes::{finishProcessList, processSnapshot},
    timeout::remaining,
};
use std::{io, time::Instant};
pub(crate) fn listProcesses(deadline: Instant, maxRecords: usize) -> io::Result<processSnapshot> {
    remaining(deadline)?;
    let mut processIds = vec![0i32; maxRecords + 1];
    let count = unsafe {
        libc::proc_listallpids(
            processIds.as_mut_ptr().cast(),
            (processIds.len() * size_of::<i32>()) as i32,
        )
    };
    if count <= 0 {
        let error = io::Error::last_os_error();
        return Err(if error.raw_os_error().unwrap_or(0) != 0 {
            error
        } else {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Native PID inventory returned no entries",
            )
        });
    }
    remaining(deadline)?;
    let count = count as usize;
    if count > processIds.len() || processIds[..count].iter().any(|value| *value < 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid native PID inventory",
        ));
    }
    let full = count == processIds.len();
    processIds.truncate(count);
    Ok(finishProcessList(
        "macosLibprocPids",
        processIds.into_iter().map(|value| value as u32).collect(),
        maxRecords,
        full,
    ))
}
