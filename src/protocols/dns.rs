//! Explicit-server DNS records, independent of OS host lookup and DNS settings.
#![allow(non_snake_case)]
pub use hickory_resolver::*;
use net::{NetError, runtime::TokioRuntimeProvider};
use proto::rr::{Name, RecordType};
use std::{
    io,
    time::{Duration, Instant},
};

fn validateTimeout(timeout: Duration) -> Result<(), NetError> {
    if timeout.is_zero() || Instant::now().checked_add(timeout).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "DNS timeout must be nonzero and representable",
        )
        .into());
    }
    Ok(())
}

/// Builds a reusable resolver using only caller-supplied name servers.
/// No system/search configuration is loaded and the hosts file is bypassed.
/// Call from a Tokio runtime. Queries may use the bounded cache and follow CNAMEs.
pub fn createResolver(
    config: config::ResolverConfig,
    timeout: Duration,
) -> Result<TokioResolver, NetError> {
    resolverBuilder(config, timeout)?.build()
}

/// Exposes the same defaults before build, for native TLS trust and resolver options.
/// Callers overriding options are responsible for their replacement policy.
pub fn resolverBuilder(
    config: config::ResolverConfig,
    timeout: Duration,
) -> Result<ResolverBuilder<TokioRuntimeProvider>, NetError> {
    validateTimeout(timeout)?;
    if config.name_servers().is_empty()
        || config
            .name_servers()
            .iter()
            .any(|server| server.connections.is_empty())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Explicit DNS servers and connection protocols are required",
        )
        .into());
    }
    let mut builder = Resolver::builder_with_config(config, TokioRuntimeProvider::default());
    let options = builder.options_mut();
    options.timeout = timeout;
    options.attempts = 0;
    options.use_hosts_file = config::ResolveHosts::Never;
    options.cache_size = 128;
    options.case_randomization = true;
    Ok(builder)
}

/// Queries an absolute DNS name with a whole-lookup deadline, including CNAME chasing.
/// Dropping the future stops waiting; already-sent packets cannot be recalled.
/// Results are Hickory's typed Lookup records/TTLs; DNS errors are not empty success.
pub async fn queryRecords(
    resolver: &TokioResolver,
    name: Name,
    recordType: RecordType,
    timeout: Duration,
) -> Result<lookup::Lookup, NetError> {
    validateTimeout(timeout)?;
    if !name.is_fqdn() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "DNS query names must be absolute (end with a dot)",
        )
        .into());
    }
    tokio::time::timeout(timeout, resolver.lookup(name, recordType))
        .await
        .map_err(|_| NetError::Timeout)?
}
