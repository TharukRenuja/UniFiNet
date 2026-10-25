//! Explicit process-handle socket scans; never an alias for a global native socket table.
#![allow(non_camel_case_types, non_snake_case)]
use super::{
    processes::{processHandle, processIdentity},
    sockets::{addressFamily, listProcessSockets, processSocketSnapshot, socketProtocol},
    timeout::remaining,
};
use std::{
    fmt, io,
    time::{Duration, Instant},
};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum processScanStop {
    allAttempted,
    recordLimit,
    deadline,
}
pub struct processSocketAttempt {
    pub identity: processIdentity,
    pub result: io::Result<processSocketSnapshot>,
}
pub struct processSocketScan {
    pub attempts: Vec<processSocketAttempt>,
    pub remainingProcesses: usize,
    pub stopReason: processScanStop,
}
impl fmt::Debug for processSocketAttempt {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("processSocketAttempt")
            .field("succeeded", &self.result.is_ok())
            .field(
                "records",
                &self
                    .result
                    .as_ref()
                    .ok()
                    .map(|value| value.snapshot.records.len()),
            )
            .finish_non_exhaustive()
    }
}
impl fmt::Debug for processSocketScan {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("processSocketScan")
            .field("attempts", &self.attempts)
            .field("remainingProcesses", &self.remainingProcesses)
            .field("stopReason", &self.stopReason)
            .finish()
    }
}
/// Query 1..=256 caller-retained processes sequentially using one cooperative deadline and
/// 1..=16384 total returned records. Per-process errors remain visible; later inputs may proceed.
/// Input order/duplicates are preserved; cross-process rows are not unique socket identities.
/// Neither allAttempted nor an empty result proves complete coverage: inspect every result and
/// its native truncation/unclassified metadata. No process discovery, elevation or network probe.
pub fn scanProcessSockets(
    processes: &[&processHandle],
    family: addressFamily,
    protocol: socketProtocol,
    timeout: Duration,
    maxRecords: usize,
) -> io::Result<processSocketScan> {
    if !(1..=256).contains(&processes.len())
        || !(1..=16384).contains(&maxRecords)
        || timeout.is_zero()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Socket scan needs 1..=256 processes, 1..=16384 records and a positive deadline",
        ));
    }
    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Socket scan deadline overflows",
        )
    })?;
    let mut report = processSocketScan {
        attempts: Vec::with_capacity(processes.len()),
        remainingProcesses: processes.len(),
        stopReason: processScanStop::allAttempted,
    };
    let mut returned = 0;
    for process in processes {
        let budget = match remaining(deadline) {
            Ok(budget) => budget,
            Err(_) => {
                report.stopReason = processScanStop::deadline;
                break;
            }
        };
        if returned == maxRecords {
            report.stopReason = processScanStop::recordLimit;
            break;
        }
        let available = maxRecords - returned;
        let result = listProcessSockets(process, family, protocol, budget, available);
        let expired = remaining(deadline).is_err();
        let result = result.and_then(|snapshot| {
            if snapshot.snapshot.records.len() > available {
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Process socket provider exceeded scan bound",
                ))
            } else if expired {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Socket scan deadline expired",
                ))
            } else {
                Ok(snapshot)
            }
        });
        if let Ok(snapshot) = &result {
            returned += snapshot.snapshot.records.len();
        }
        report.attempts.push(processSocketAttempt {
            identity: process.identity().clone(),
            result,
        });
        report.remainingProcesses -= 1;
        if expired {
            report.stopReason = processScanStop::deadline;
            break;
        }
    }
    Ok(report)
}
