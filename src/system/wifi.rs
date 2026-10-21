//! Passive Wi-Fi inspection. Provider scope is explicit; no discovery or control.
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    io,
    time::{Duration, Instant},
};

/// NetworkManager global radio switches, not per-device connection or reachability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct networkManagerRadioState {
    pub provider: &'static str,
    pub softwareEnabled: bool,
    pub hardwareEnabled: bool,
}

/// Reads two existing NetworkManager properties without activation, scanning or writes.
/// Sequential reads are not atomic. Use an ordinary-user worker; the deadline is
/// cooperative and cannot interrupt blocking bus connection/authentication work.
/// Other operating systems return Unsupported; absence/denial remains a native error.
pub fn readNetworkManagerRadioState(timeout: Duration) -> io::Result<networkManagerRadioState> {
    if timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Radio query needs nonzero timeout",
        ));
    }
    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Radio deadline is not representable",
        )
    })?;
    #[cfg(target_os = "linux")]
    let result = crate::platform::linux::wifi::readRadio(deadline);
    #[cfg(not(target_os = "linux"))]
    let result = Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "NetworkManager radio inspection requires Linux",
    ));
    super::timeout::remaining(deadline)?;
    result
}
