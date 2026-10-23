#![allow(non_snake_case)]
use std::{
    io,
    os::fd::{AsRawFd, BorrowedFd},
    time::{Duration, Instant},
};
pub(super) fn waitReadable(fd: BorrowedFd<'_>, millis: u32) -> io::Result<bool> {
    let deadline = Instant::now() + Duration::from_millis(u64::from(millis));
    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Ok(false);
        };
        let timeout = remaining
            .as_nanos()
            .div_ceil(1_000_000)
            .min(i32::MAX as u128) as i32;
        let mut row = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let status = unsafe { libc::poll(&mut row, 1, timeout) };
        if status < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if status == 0 {
            return Ok(false);
        }
        if row.revents & libc::POLLNVAL != 0 {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        }
        if row.revents & (libc::POLLERR | libc::POLLHUP) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Packet device reports error or hangup",
            ));
        }
        if row.revents & libc::POLLIN != 0 {
            return Ok(true);
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Unexpected packet readiness flags",
        ));
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    use std::{
        io::{Read, Write},
        os::{fd::AsFd, unix::net::UnixStream},
    };
    #[test]
    fn idleDataAndHangup() {
        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        assert!(!waitReadable(reader.as_fd(), 1).unwrap());
        writer.write_all(&[1]).unwrap();
        assert!(waitReadable(reader.as_fd(), 100).unwrap());
        let mut byte = [0];
        reader.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [1]);
        drop(writer);
        assert_eq!(
            waitReadable(reader.as_fd(), 100).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }
}
