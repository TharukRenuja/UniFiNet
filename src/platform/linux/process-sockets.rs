//! One INET_DIAG table joined with bounded, bracketed procfs inode associations.
#![allow(non_snake_case)]
use crate::system::sockets::{
    addressFamily, associationBasis, processAssociation, remaining, socketProtocol, socketSnapshot,
};
use std::{io, time::Instant};
pub(crate) fn listProcessSockets(
    processId: u32,
    family: addressFamily,
    protocol: socketProtocol,
    deadline: Instant,
    maxRecords: usize,
) -> io::Result<(socketSnapshot, Option<usize>)> {
    let mut before = super::listSocketDescriptors(processId, deadline, 16384)?;
    let mut snapshot = super::listSockets(family, protocol, deadline, 16384)?;
    let mut after = super::listSocketDescriptors(processId, deadline, 16384)?;
    before.records.sort_unstable_by_key(|row| row.descriptor);
    after.records.sort_unstable_by_key(|row| row.descriptor);
    if before.records != after.records || before.truncated != after.truncated {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "Process socket descriptors changed during query",
        ));
    }
    let inodes: std::collections::HashSet<_> = before
        .records
        .iter()
        .filter_map(|row| row.nativeInode)
        .collect();
    snapshot
        .records
        .retain(|row| row.nativeInode.is_some_and(|inode| inodes.contains(&inode)));
    for row in &mut snapshot.records {
        row.processAssociations = Some(vec![processAssociation {
            processId,
            basis: associationBasis::nativeDescriptorInodeMatch,
        }]);
    }
    snapshot.truncated |= before.truncated || snapshot.records.len() > maxRecords;
    snapshot.records.truncate(maxRecords);
    snapshot.provider = "linuxProcessInetDiag";
    remaining(deadline)?;
    Ok((snapshot, None))
}
