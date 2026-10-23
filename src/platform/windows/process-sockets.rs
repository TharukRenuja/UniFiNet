//! Native table PID associations; no descriptor or exclusive-owner inference.
#![allow(non_snake_case)]
use crate::system::sockets::{addressFamily, socketProtocol, socketSnapshot};
use std::{io, time::Instant};
pub(crate) fn listProcessSockets(
    processId: u32,
    family: addressFamily,
    protocol: socketProtocol,
    deadline: Instant,
    maxRecords: usize,
) -> io::Result<(socketSnapshot, Option<usize>)> {
    let mut snapshot = super::listSockets(family, protocol, deadline, 16384)?;
    snapshot.records.retain(|row| {
        row.processAssociations
            .as_ref()
            .is_some_and(|owners| owners.iter().any(|owner| owner.processId == processId))
    });
    snapshot.truncated |= snapshot.records.len() > maxRecords;
    snapshot.records.truncate(maxRecords);
    Ok((snapshot, None))
}
