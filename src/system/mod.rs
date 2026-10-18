//! OS network inspection.
pub mod dns;
#[cfg(feature = "interfaces")]
pub mod interfaces;
#[cfg(feature = "inventory")]
pub mod inventory;
#[cfg(feature = "processInfo")]
pub mod processes;
#[cfg(feature = "socketInfo")]
pub mod sockets;

#[cfg(feature = "socketInfo")]
pub(crate) mod timeout;
