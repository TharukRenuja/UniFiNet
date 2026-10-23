//! Descriptor scan with explicit unsupported classification and native error propagation.
#![allow(non_snake_case)]
use crate::system::sockets::{addressFamily, remaining, socketProtocol, socketSnapshot};
use std::{io, time::Instant};
pub(crate) fn listProcessSockets(
    processId: u32,
    family: addressFamily,
    protocol: socketProtocol,
    deadline: Instant,
    maxRecords: usize,
) -> io::Result<(socketSnapshot, Option<usize>)> {
    let mut before = super::listSocketDescriptors(processId, deadline, 16384)?;
    let mut records = Vec::new();
    let mut unclassified = 0;
    let mut truncated = before.truncated;
    for descriptor in &before.records {
        remaining(deadline)?;
        match super::getProcessSocket(processId, descriptor.descriptor, deadline) {
            Ok(detail) if detail.family == family && detail.protocol == protocol => {
                if records.len() == maxRecords {
                    truncated = true;
                    break;
                }
                records.push(detail.record);
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::Unsupported => unclassified += 1,
            Err(error) => return Err(error),
        }
    }
    let mut after = super::listSocketDescriptors(processId, deadline, 16384)?;
    before.records.sort_unstable_by_key(|row| row.descriptor);
    after.records.sort_unstable_by_key(|row| row.descriptor);
    if before != after {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "Process socket descriptors changed during query",
        ));
    }
    remaining(deadline)?;
    Ok((
        socketSnapshot {
            provider: "macosProcessDescriptors",
            family,
            protocol,
            records,
            truncated,
        },
        Some(unclassified),
    ))
}
