#[cfg(feature = "systemDns")]
mod dns;
#[cfg(feature = "systemDns")]
pub(crate) use dns::getDnsConfiguration;
#[cfg(feature = "socketInfo")]
mod model;
#[cfg(feature = "socketInfo")]
mod sockets;
#[cfg(feature = "socketInfo")]
pub(crate) use sockets::listSockets;
