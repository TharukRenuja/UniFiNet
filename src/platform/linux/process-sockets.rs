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
    withDescriptors(processId, deadline, |before| {
        let mut snapshot = super::listSockets(family, protocol, deadline, 16384)?;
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
        Ok((snapshot, None))
    })
}

#[allow(non_camel_case_types)]
fn withDescriptors<result>(
    processId: u32,
    deadline: Instant,
    query: impl FnOnce(&crate::system::sockets::socketDescriptors) -> io::Result<result>,
) -> io::Result<result> {
    let mut before = super::listSocketDescriptors(processId, deadline, 16384)?;
    let result = query(&before)?;
    let mut after = super::listSocketDescriptors(processId, deadline, 16384)?;
    before.records.sort_unstable_by_key(|row| row.descriptor);
    after.records.sort_unstable_by_key(|row| row.descriptor);
    if before.records != after.records || before.truncated != after.truncated {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "Process socket descriptors changed during query",
        ));
    }
    remaining(deadline)?;
    Ok(result)
}
#[cfg(feature = "processTcpInfo")]
pub(crate) fn listProcessTcpConnections(
    processId: u32,
    family: addressFamily,
    deadline: Instant,
    maxRecords: usize,
) -> io::Result<crate::system::tcp::tcpConnectionSnapshot> {
    withDescriptors(processId, deadline, |before| {
        let mut snapshot = super::listTcpConnections(family, deadline, 16384)?;
        let inodes: std::collections::HashSet<_> = before
            .records
            .iter()
            .filter_map(|row| row.nativeInode)
            .collect();
        snapshot.records.retain(|row| {
            row.socket
                .nativeInode
                .is_some_and(|inode| inodes.contains(&inode))
        });
        for row in &mut snapshot.records {
            row.socket.processAssociations = Some(vec![processAssociation {
                processId,
                basis: associationBasis::nativeDescriptorInodeMatch,
            }]);
        }
        snapshot.truncated |= before.truncated || snapshot.records.len() > maxRecords;
        snapshot.records.truncate(maxRecords);
        snapshot.provider = "linuxProcessInetDiagTcpInfo";
        Ok(snapshot)
    })
}

#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn descriptorChangeInsideAcquisitionIsRejected() {
        if std::env::var("unifinetDescriptorFixture").as_deref() != Ok("change") {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "platform::linux::processSockets::checks::descriptorChangeInsideAcquisitionIsRejected", "--test-threads=1"])
                .env("unifinetDescriptorFixture", "change")
                .spawn()
                .unwrap();
            let deadline = Instant::now() + std::time::Duration::from_secs(5);
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        assert!(status.success());
                        return;
                    }
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(std::time::Duration::from_millis(10))
                    }
                    _ => {
                        let _ = child.kill();
                        let _ = child.wait();
                        panic!("Isolated descriptor-change fixture failed to finish");
                    }
                }
            }
        }
        // Other parallel tests churn this process's descriptors; isolate the acquisition bracket.
        let mut added = None;
        let result = withDescriptors(
            std::process::id(),
            Instant::now() + std::time::Duration::from_secs(3),
            |_| {
                added = Some(std::net::TcpListener::bind("127.0.0.1:0").unwrap());
                Ok(())
            },
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
        drop(added);
    }
}
