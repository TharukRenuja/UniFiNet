//! Native link kinds/types; no name-based VPN or encryption inference.
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    io,
    time::{Duration, Instant},
};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum interfaceKindProvider {
    linuxRtnetlink,
    windowsIpHelper,
    macosRouting,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct interfaceKind {
    pub interfaceIndex: u32,
    pub nativeInterfaceId: Option<u64>,
    /// ARPHRD on Linux, IF_TYPE on Windows, IFT on macOS: compare within a provider.
    pub nativeType: u32,
    /// Linux IFLA_INFO_KIND when present; absence does not establish physical hardware.
    pub nativeKind: Option<String>,
    /// Windows TunnelType only when native Type is IF_TYPE_TUNNEL.
    pub nativeTunnelType: Option<i32>,
}
#[derive(Clone, Debug)]
pub struct interfaceKindSnapshot {
    pub provider: interfaceKindProvider,
    pub records: Vec<interfaceKind>,
    pub truncated: bool,
    pub queryStarted: Instant,
    pub queryFinished: Instant,
}
/// Read native link type evidence without configuration, probes or interface-name heuristics.
/// Indices may be reused; split inventory/counter queries are not atomically correlated.
/// Native calls are cooperative and can finish late. No tunnel ownership/protection claim.
pub fn listInterfaceKinds(
    timeout: Duration,
    maxRecords: usize,
) -> io::Result<interfaceKindSnapshot> {
    let queryStarted = Instant::now();
    if timeout.is_zero() || !(1..=16384).contains(&maxRecords) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Interface kinds need timeout and1..=16384 limit",
        ));
    }
    let deadline = queryStarted
        .checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Invalid link-kind deadline"))?;
    #[cfg(target_os = "linux")]
    let (provider, records) = (
        interfaceKindProvider::linuxRtnetlink,
        crate::platform::linux::kinds::read(deadline, maxRecords)?,
    );
    #[cfg(windows)]
    let (provider, records) = (
        interfaceKindProvider::windowsIpHelper,
        crate::platform::windows::kinds::read(deadline, maxRecords)?,
    );
    #[cfg(target_os = "macos")]
    let (provider, records) = (
        interfaceKindProvider::macosRouting,
        crate::platform::macos::kinds::read(deadline, maxRecords)?,
    );
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        let _ = deadline;
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Native interface kind inventory unavailable",
        ));
    }
    #[cfg(any(target_os = "linux", windows, target_os = "macos"))]
    {
        let (records, truncated) = records;
        crate::system::timeout::remaining(deadline)?;
        Ok(interfaceKindSnapshot {
            provider,
            records,
            truncated,
            queryStarted,
            queryFinished: Instant::now(),
        })
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn invalidBudgetsDoNotReachNativeReaders() {
        for timeout in [Duration::ZERO, Duration::MAX] {
            assert_eq!(
                listInterfaceKinds(timeout, 1).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        for limit in [0, 16385] {
            assert_eq!(
                listInterfaceKinds(Duration::from_secs(1), limit)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }
}
