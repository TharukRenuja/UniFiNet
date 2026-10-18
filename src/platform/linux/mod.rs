#[cfg(feature = "systemDns")]
mod dns;
#[cfg(feature = "systemDns")]
pub(crate) use dns::getDnsConfiguration;
#[cfg(feature = "socketInfo")]
mod sockets;
#[cfg(feature = "socketInfo")]
pub(crate) use sockets::listSockets;
#[cfg(feature = "processInfo")]
mod processes;
#[cfg(feature = "processInfo")]
pub(crate) use processes::{openProcess, pinnedProcess};

#[cfg(feature = "socketInfo")]
mod descriptors;
#[cfg(feature = "socketInfo")]
pub(crate) use descriptors::listSocketDescriptors;

#[cfg(feature = "socketInfo")]
mod netlink;
