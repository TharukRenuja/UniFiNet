//! Bounded procfs descriptor association, without claims of process generation identity.
#![allow(non_snake_case)]
use crate::system::sockets::{remaining, socketDescriptor, socketDescriptors};
use std::{
    fs, io,
    mem::MaybeUninit,
    os::{fd::AsRawFd, unix::ffi::OsStrExt},
    time::Instant,
};
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn inode(bytes: &[u8]) -> io::Result<Option<u64>> {
    let Some(value) = bytes.strip_prefix(b"socket:[") else {
        return Ok(None);
    };
    let value = value
        .strip_suffix(b"]")
        .ok_or_else(|| invalid("Malformed socket inode link"))?;
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return Err(invalid("Invalid socket inode"));
    }
    let value = std::str::from_utf8(value)
        .map_err(|_| invalid("Invalid socket inode"))?
        .parse::<u64>()
        .map_err(|_| invalid("Socket inode out of range"))?;
    if value == 0 {
        return Err(invalid("Zero socket inode"));
    }
    Ok(Some(value))
}
fn openDirectory(processId: u32) -> io::Result<fs::File> {
    let namespacePid = fs::read_link("/proc/self")?;
    let namespacePid = namespacePid
        .to_str()
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or_else(|| invalid("Invalid procfs namespace identity"))?;
    if namespacePid != std::process::id() {
        return Err(invalid("Procfs and caller PID namespaces do not match"));
    }
    let path = format!("/proc/{processId}/fd");
    let directory = fs::File::open(&path)?;
    let mut info = MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(directory.as_raw_fd(), info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { info.assume_init() }.f_type != libc::PROC_SUPER_MAGIC {
        return Err(invalid("Descriptor metadata is not from procfs"));
    }
    Ok(directory)
}
pub(crate) fn listSocketDescriptors(
    processId: u32,
    deadline: Instant,
    maxRecords: usize,
) -> io::Result<socketDescriptors> {
    let directory = openDirectory(processId)?;
    // Keep lookups anchored to the opened directory even if the numeric PID is reused.
    let entries = fs::read_dir(format!("/proc/self/fd/{}", directory.as_raw_fd()))?;
    let mut records = Vec::new();
    let mut truncated = false;
    for (index, entry) in entries.enumerate() {
        remaining(deadline)?;
        if index >= 65536 {
            truncated = true;
            break;
        }
        let entry = entry?;
        let name = entry.file_name();
        let name = name.as_bytes();
        if name.is_empty() || !name.iter().all(u8::is_ascii_digit) {
            return Err(invalid("Invalid procfs descriptor name"));
        }
        let descriptor = std::str::from_utf8(name)
            .map_err(|_| invalid("Invalid descriptor name"))?
            .parse()
            .map_err(|_| invalid("Descriptor out of range"))?;
        let link = fs::read_link(entry.path())?;
        if let Some(nativeInode) = inode(link.as_os_str().as_bytes())? {
            if records.len() == maxRecords {
                truncated = true;
                break;
            }
            records.push(socketDescriptor {
                descriptor,
                nativeInode: Some(nativeInode),
            });
        }
    }
    remaining(deadline)?;
    Ok(socketDescriptors {
        provider: "linuxProcDescriptors",
        processId,
        records,
        truncated,
    })
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn onlyStrictSocketLinksAreAccepted() {
        assert_eq!(inode(b"socket:[1234]").unwrap(), Some(1234));
        assert_eq!(inode(b"/a/private/path").unwrap(), None);
        assert_eq!(inode(b"pipe:[42]").unwrap(), None);
        for value in [
            b"socket:[]".as_slice(),
            b"socket:[0]",
            b"socket:[-1]",
            b"socket:[+1]",
            b"socket:[1",
            b"socket:[18446744073709551616]",
        ] {
            assert!(inode(value).is_err());
        }
    }
}

fn readInode(directory: &fs::File, descriptor: u32) -> io::Result<u64> {
    let link = fs::read_link(format!(
        "/proc/self/fd/{}/{descriptor}",
        directory.as_raw_fd()
    ))?;
    inode(link.as_os_str().as_bytes())?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "Descriptor is not a procfs socket link",
        )
    })
}
fn selectSocket(
    snapshot: crate::system::sockets::socketSnapshot,
    wantedInode: u64,
    processId: u32,
    descriptor: u32,
) -> io::Result<Option<crate::system::sockets::processSocketDetails>> {
    use crate::system::sockets::{
        addressFamily, associationBasis, processAssociation, processSocketDetails,
    };
    if snapshot.truncated {
        return Err(io::Error::other(
            "Socket table truncated; descriptor association is unavailable",
        ));
    }
    let mut found = None;
    for mut record in snapshot.records {
        if record.nativeInode != Some(wantedInode) {
            continue;
        }
        if found.is_some() {
            return Err(invalid("Ambiguous socket inode match"));
        }
        record.processAssociations = Some(vec![processAssociation {
            processId,
            basis: associationBasis::nativeDescriptorInodeMatch,
        }]);
        found = Some(processSocketDetails {
            provider: "linuxProcInetDiag",
            processId,
            descriptor,
            family: snapshot.family,
            protocol: snapshot.protocol,
            nativeFamily: match snapshot.family {
                addressFamily::ipv4 => libc::AF_INET as u32,
                addressFamily::ipv6 => libc::AF_INET6 as u32,
            },
            record,
        });
    }
    Ok(found)
}
pub(crate) fn getProcessSocket(
    processId: u32,
    descriptor: u32,
    deadline: Instant,
) -> io::Result<crate::system::sockets::processSocketDetails> {
    use crate::system::sockets::{addressFamily, socketProtocol};
    remaining(deadline)?;
    let directory = openDirectory(processId)?;
    let before = readInode(&directory, descriptor)?;
    for family in [addressFamily::ipv4, addressFamily::ipv6] {
        for protocol in [socketProtocol::tcp, socketProtocol::udp] {
            remaining(deadline)?;
            let snapshot = super::sockets::listSockets(family, protocol, deadline, 16384)?;
            let result = selectSocket(snapshot, before, processId, descriptor)?;
            if let Some(result) = result {
                if readInode(&directory, descriptor)? != before {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "Descriptor inode changed during socket query",
                    ));
                }
                remaining(deadline)?;
                return Ok(result);
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "Socket absent from supported named TCP/UDP tables in the calling network namespace",
    ))
}

#[cfg(test)]
mod detailChecks {
    use super::*;
    use crate::system::sockets::{
        addressFamily, associationBasis, socketEndpoint, socketProtocol, socketRecord,
        socketSnapshot,
    };
    fn snapshot() -> socketSnapshot {
        socketSnapshot {
            provider: "fixture",
            family: addressFamily::ipv4,
            protocol: socketProtocol::tcp,
            truncated: false,
            records: vec![socketRecord {
                processAssociations: None,
                localEndpoint: socketEndpoint {
                    address: "127.0.0.1".parse().unwrap(),
                    port: 1234,
                    scopeId: None,
                },
                remoteEndpoint: None,
                tcpState: None,
                nativeState: None,
                interfaceIndex: None,
                nativeCookie: Some(456),
                nativeInode: Some(123),
                nativeUid: Some(1000),
            }],
        }
    }
    #[test]
    fn onlyCompleteUniqueMatchesCreateDescriptorAssociation() {
        assert!(selectSocket(snapshot(), 999, 42, 7).unwrap().is_none());
        let result = selectSocket(snapshot(), 123, 42, 7).unwrap().unwrap();
        assert_eq!(result.record.nativeCookie, Some(456));
        assert_eq!(result.record.nativeInode, Some(123));
        assert_eq!(result.record.nativeUid, Some(1000));
        assert_eq!(
            result.record.processAssociations.unwrap()[0].basis,
            associationBasis::nativeDescriptorInodeMatch
        );
        let mut duplicate = snapshot();
        duplicate.records.push(duplicate.records[0].clone());
        assert!(selectSocket(duplicate, 123, 42, 7).is_err());
        let mut partial = snapshot();
        partial.truncated = true;
        assert!(selectSocket(partial, 123, 42, 7).is_err());
    }
}
