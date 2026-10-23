#![allow(non_snake_case)]
use crate::system::tcp::tcpByteCounter;
use std::io;
pub(crate) fn read32(bytes: &[u8], offset: usize) -> io::Result<u32> {
    offset
        .checked_add(4)
        .and_then(|end| bytes.get(offset..end))
        .map(|bytes| u32::from_ne_bytes(bytes.try_into().unwrap()))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Native TCP info prefix is incomplete",
            )
        })
}
pub(crate) fn counter64(bytes: &[u8], offset: usize) -> Option<tcpByteCounter> {
    offset
        .checked_add(8)
        .and_then(|end| bytes.get(offset..end))
        .map(|bytes| tcpByteCounter {
            value: u64::from_ne_bytes(bytes.try_into().unwrap()),
            bitWidth: 64,
        })
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn absentAndReportedZeroCountersStayDistinct() {
        assert_eq!(counter64(&[0; 7], 0), None);
        assert_eq!(
            counter64(&[0; 8], 0),
            Some(tcpByteCounter {
                value: 0,
                bitWidth: 64
            })
        );
        assert_eq!(counter64(&[0; 8], usize::MAX), None);
        assert_eq!(
            read32(&[0; 3], 0).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
