//! Typed observation evidence shared by native collectors and optional accounting.
#![allow(non_snake_case, non_camel_case_types)]
use std::fmt;

pub fn validateUtcTimestamp(date: &str) -> Result<(), String> {
    // Collector emits a fixed UTC timestamp; do not accept arbitrary display text.
    if date.len() != 30
        || !date.bytes().enumerate().all(|(index, value)| match index {
            4 | 7 => value == b'-',
            10 => value == b'T',
            13 | 16 => value == b':',
            19 => value == b'.',
            29 => value == b'Z',
            _ => value.is_ascii_digit(),
        })
    {
        return Err("Invalid collector UTC timestamp".into());
    }
    let year: u32 = date[0..4].parse().unwrap();
    let month: u32 = date[5..7].parse().unwrap();
    let day: u32 = date[8..10].parse().unwrap();
    let hour: u32 = date[11..13].parse().unwrap();
    let minute: u32 = date[14..16].parse().unwrap();
    let second: u32 = date[17..19].parse().unwrap();
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        _ => 0,
    };
    if year == 0 || day == 0 || day > days || hour > 23 || minute > 59 || second > 59 {
        return Err("Invalid collector UTC calendar value".into());
    }
    Ok(())
}

#[derive(Clone, PartialEq)]
pub struct counterSample {
    pub sampleIndex: u64,
    pub socketCookie: u64,
    pub ownerPid: u32,
    pub processStartedNs: u64,
    pub identityState: String,
    pub sentBytes: u64,
    pub receivedBytes: u64,
    pub monotonicNs: Option<u64>,
    pub observedAt: Option<String>,
}

// Diagnostic formatting must not implicitly log process, timing or usage evidence.
impl fmt::Debug for counterSample {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.debug_struct("counterSample").finish_non_exhaustive()
    }
}

impl counterSample {
    pub fn validate(&self) -> Result<(), String> {
        if self.socketCookie == 0 {
            return Err("Socket cookie must be nonzero".into());
        }
        match self.identityState.as_str() {
            "observed" if self.ownerPid > 0 && self.processStartedNs > 0 => {}
            "pidOnly" if self.ownerPid > 0 && self.processStartedNs == 0 => {}
            "unknown" | "shared" if self.ownerPid == 0 && self.processStartedNs == 0 => {}
            _ => return Err("Invalid ownership evidence".into()),
        }
        if self.monotonicNs.is_some() != self.observedAt.is_some() {
            return Err("Both clock fields must be present or unavailable".into());
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct measurementContext {
    pub byteBasis: String,
    pub processTimeBasis: String,
}

pub fn validateSessionId(sessionId: &str) -> Result<(), String> {
    if sessionId.is_empty()
        || sessionId.len() > 128
        || !sessionId
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err("Invalid collector session identifier".into());
    }
    Ok(())
}
