#[cfg(feature = "systemDns")]
mod dns;
#[cfg(feature = "systemDns")]
mod model;
#[cfg(feature = "systemDns")]
pub(crate) use dns::getDnsConfiguration;
#[cfg(feature = "socketInfo")]
mod descriptors;
#[cfg(feature = "socketInfo")]
pub(crate) use descriptors::listSocketDescriptors;
