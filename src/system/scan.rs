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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum visibleSocketScanStop {
    allAttempted,
    processLimit,
    recordLimit,
    deadline,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct visibleSocketFailure {
    pub kind: io::ErrorKind,
    pub message: String,
}
impl From<io::Error> for visibleSocketFailure {
    fn from(error: io::Error) -> Self {
        Self {
            kind: error.kind(),
            message: error.to_string(),
        }
    }
}
pub struct visibleSocketAttempt {
    pub processId: u32,
    pub identity: Option<processIdentity>,
    pub result: Result<processSocketSnapshot, visibleSocketFailure>,
}
impl fmt::Debug for visibleSocketAttempt {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("visibleSocketAttempt")
            .field("processId", &self.processId)
            .field("identityKnown", &self.identity.is_some())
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
pub struct visibleProcessSocketScan {
    pub inventoryProvider: &'static str,
    /// The native PID inventory reached its bound; other visible processes may be omitted.
    pub inventoryTruncated: bool,
    pub attempts: Vec<visibleSocketAttempt>,
    /// Unattempted candidates from `processIds`; excludes processes omitted by truncated inventory.
    pub remainingProcesses: usize,
    pub stopReason: visibleSocketScanStop,
}
impl fmt::Debug for visibleProcessSocketScan {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("visibleProcessSocketScan")
            .field("inventoryProvider", &self.inventoryProvider)
            .field("inventoryTruncated", &self.inventoryTruncated)
            .field("attempts", &self.attempts)
            .field("remainingProcesses", &self.remainingProcesses)
            .field("stopReason", &self.stopReason)
            .finish()
    }
}
/// Discovers and scans up to 256 visible processes using one cooperative deadline and a
/// total socket-row bound. Inventory, process-open and per-process descriptor failures remain
/// visible; truncation never means complete system coverage. This is a process scan, not a
/// native global socket table or an atomic snapshot. No elevation or network probe is performed.
pub fn scanMacosVisibleProcessSockets(
    family: addressFamily,
    protocol: socketProtocol,
    timeout: Duration,
    maxProcesses: usize,
    maxRecords: usize,
) -> io::Result<visibleProcessSocketScan> {
    if timeout.is_zero() || !(1..=256).contains(&maxProcesses) || !(1..=16384).contains(&maxRecords)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Visible socket scan needs a positive deadline, 1..=256 processes and 1..=16384 records",
        ));
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (family, protocol, maxProcesses, maxRecords);
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Visible-process socket discovery scan is implemented only for macOS",
        ));
    }
    #[cfg(target_os = "macos")]
    {
        let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Visible socket scan deadline overflows",
            )
        })?;
        let inventory = super::processes::listProcesses(remaining(deadline)?, maxProcesses)?;
        let mut report = visibleProcessSocketScan {
            inventoryProvider: inventory.provider,
            inventoryTruncated: inventory.truncated,
            attempts: Vec::with_capacity(inventory.processIds.len()),
            remainingProcesses: inventory.processIds.len(),
            stopReason: if inventory.truncated {
                visibleSocketScanStop::processLimit
            } else {
                visibleSocketScanStop::allAttempted
            },
        };
        let mut returned = 0;
        for processId in inventory.processIds {
            let budget = match remaining(deadline) {
                Ok(value) => value,
                Err(_) => {
                    report.stopReason = visibleSocketScanStop::deadline;
                    break;
                }
            };
            if returned == maxRecords {
                report.stopReason = visibleSocketScanStop::recordLimit;
                break;
            }
            let process = match super::processes::openProcess(processId) {
                Ok(value) => value,
                Err(error) => {
                    let expired = remaining(deadline).is_err();
                    report.attempts.push(visibleSocketAttempt {
                        processId,
                        identity: None,
                        result: Err(if expired {
                            visibleSocketFailure {
                                kind: io::ErrorKind::TimedOut,
                                message: "Visible socket scan deadline expired".to_owned(),
                            }
                        } else {
                            error.into()
                        }),
                    });
                    report.remainingProcesses -= 1;
                    if expired {
                        report.stopReason = visibleSocketScanStop::deadline;
                        break;
                    }
                    continue;
                }
            };
            let identity = process.identity().clone();
            let available = maxRecords - returned;
            let result = listProcessSockets(&process, family, protocol, budget, available)
                .map_err(Into::into);
            let expired = remaining(deadline).is_err();
            let result = if expired {
                Err(visibleSocketFailure {
                    kind: io::ErrorKind::TimedOut,
                    message: "Visible socket scan deadline expired".to_owned(),
                })
            } else {
                result
            };
            if let Ok(snapshot) = &result {
                returned += snapshot.snapshot.records.len();
            }
            report.attempts.push(visibleSocketAttempt {
                processId,
                identity: Some(identity),
                result,
            });
            report.remainingProcesses -= 1;
            if expired {
                report.stopReason = visibleSocketScanStop::deadline;
                break;
            }
        }
        Ok(report)
    }
}

#[cfg(test)]
mod visibleScanChecks {
    use super::*;

    #[test]
    fn visibleScanRejectsInvalidBoundsBeforeInventory() {
        assert_eq!(
            scanMacosVisibleProcessSockets(
                addressFamily::ipv4,
                socketProtocol::tcp,
                Duration::from_secs(1),
                0,
                1,
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
