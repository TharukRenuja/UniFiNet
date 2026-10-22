//! Scan target validation and uncertainty-preserving completion; no native calls.
#![allow(non_snake_case)]
use crate::system::{
    timeout::remaining,
    wifi::{windowsScanError, windowsScanReceipt},
};
use std::{io, time::Instant};
pub(super) fn normalizeGuid(value: &str) -> io::Result<String> {
    if value.len() != 36
        || value.bytes().enumerate().any(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte != b'-'
            } else {
                !byte.is_ascii_hexdigit()
            }
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Wi-Fi scan target needs a canonical interface GUID",
        ));
    }
    Ok(value.to_ascii_lowercase())
}
pub(super) fn finish(
    result: io::Result<windowsScanReceipt>,
    deadline: Instant,
    submissionAttempted: bool,
) -> io::Result<windowsScanReceipt> {
    let nativeOsError = result.as_ref().err().and_then(io::Error::raw_os_error);
    remaining(deadline).and(result).map_err(|error| {
        io::Error::new(
            error.kind(),
            windowsScanError {
                submissionAttempted,
                nativeOsError: nativeOsError.or(error.raw_os_error()),
            },
        )
    })
}
#[cfg(test)]
#[path = "../../../tests/support/windows-scan.rs"]
mod checks;
