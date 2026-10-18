//! Private native backends; public operations live in responsibility-based modules.
#[cfg(all(feature = "systemDns", target_os = "linux"))]
pub(crate) mod linux;
#[cfg(all(feature = "systemDns", target_os = "windows"))]
pub(crate) mod windows;
