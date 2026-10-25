//! Descriptor scan with explicit unsupported classification and native error propagation.
#![allow(non_snake_case)]
#[cfg(target_os = "macos")]
use crate::system::sockets::{addressFamily, remaining, socketProtocol, socketSnapshot};
use std::io;
#[cfg(target_os = "macos")]
use std::time::Instant;
fn isUnclassified(kind: io::ErrorKind, nativeCode: Option<i32>) -> bool {
    kind == io::ErrorKind::Unsupported && nativeCode.is_none()
}
#[cfg(target_os = "macos")]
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
            Err(error) if isUnclassified(error.kind(), error.raw_os_error()) => unclassified += 1,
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

#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn nativeUnsupportedIsNotAnUnclassifiedDescriptor() {
        assert!(isUnclassified(io::ErrorKind::Unsupported, None));
        assert!(!isUnclassified(io::ErrorKind::Unsupported, Some(45)));
        assert!(!isUnclassified(io::ErrorKind::PermissionDenied, Some(1)));
        assert!(!isUnclassified(io::ErrorKind::InvalidData, None));
        let native = io::Error::from_raw_os_error(45);
        assert!(!isUnclassified(native.kind(), native.raw_os_error()));
        assert_eq!(native.raw_os_error(), Some(45));
    }
}
