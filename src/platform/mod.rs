//! Private native backends; public operations live in responsibility-based modules.
#[cfg(all(
    any(feature = "systemDns", feature = "socketInfo"),
    target_os = "linux"
))]
pub(crate) mod linux;
#[cfg(all(feature = "systemDns", target_os = "macos"))]
pub(crate) mod macos;
#[cfg(all(test, feature = "systemDns", not(target_os = "macos")))]
#[path = "macos/model.rs"]
mod macosDnsModel;
#[cfg(all(feature = "systemDns", target_os = "windows"))]
pub(crate) mod windows;
