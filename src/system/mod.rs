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

#[cfg(any(feature = "socketInfo", feature = "neighborInfo"))]
pub(crate) mod timeout;

/// IP family shared by native inspection queries.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum addressFamily {
    ipv4,
    ipv6,
}
#[cfg(feature = "neighborInfo")]
pub mod neighbors;
