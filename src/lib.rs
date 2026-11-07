//! Reusable networking modules. Native capabilities and protocol coverage vary by feature/OS.

#[cfg(any(
    feature = "actionAuth",
    feature = "tunnel",
    feature = "firewall",
    feature = "wifiControl",
    feature = "vpnControl",
    feature = "interfaceControl",
    feature = "dnsControl"
))]
pub mod control;
pub mod diagnostics;
pub mod observe;
pub mod protocols;
pub mod system;

// Preserve the first API while new consumers can use the responsibility-based modules.
#[cfg(feature = "legacyAccounting")]
pub use observe::accounting::observationCore;
pub use observe::measurement::{
    counterSample, measurementContext, validateSessionId, validateUtcTimestamp,
};
#[cfg(feature = "interfaces")]
pub use system::interfaces;

mod platform;

/// Build-time support only; no native probing or privilege checks.
pub mod capabilities;
