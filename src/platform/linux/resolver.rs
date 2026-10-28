//! Explicit GIO-selected URL proxy resolution, which can invoke active native providers.
#![allow(non_snake_case)]
use crate::system::{
    proxies::{proxyCandidate, proxyResolution, proxyResolutionError},
    timeout::remaining,
};
use gio::{
    ProxyResolver,
    prelude::{ObjectExt, ProxyResolverExt},
};
use std::{io, time::Instant};
fn nativeError(error: gio::glib::Error) -> io::Error {
    // Native message can embed target/proxy secrets; preserve domain/code without that text.
    io::Error::other(proxyResolutionError {
        nativeDomain: error.domain().as_str().to_string(),
        nativeCode: error.code(),
    })
}
fn candidates(values: impl IntoIterator<Item = String>) -> io::Result<Vec<proxyCandidate>> {
    let mut result = Vec::new();
    let mut total = 0;
    for nativeUri in values {
        if result.len() >= 128
            || nativeUri.is_empty()
            || nativeUri.len() > 65536
            || nativeUri.contains('\0')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Native proxy candidate exceeds limits or is empty",
            ));
        }
        total += nativeUri.len();
        if total > 256 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Native proxy candidate total exceeds limit",
            ));
        }
        result.push(proxyCandidate { nativeUri });
    }
    if result.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Native proxy resolver returned no candidates",
        ));
    }
    Ok(result)
}
fn lookup(resolver: &ProxyResolver, uri: &str, deadline: Instant) -> io::Result<proxyResolution> {
    remaining(deadline)?;
    // Default selection checks support already; GSimpleProxyResolver has no support vfunc.
    let values = resolver
        .lookup(uri, gio::Cancellable::NONE)
        .map_err(nativeError);
    remaining(deadline)?;
    let candidates = candidates(values?.into_iter().map(|value| value.to_string()))?;
    remaining(deadline)?;
    Ok(proxyResolution {
        provider: "gioDefaultResolver",
        nativeResolverType: resolver.type_().name().to_owned(),
        candidates,
    })
}
pub(crate) fn readProxyResolverType() -> String {
    ProxyResolver::default().type_().name().to_owned()
}
pub(crate) fn resolveProxyForUri(uri: &str, deadline: Instant) -> io::Result<proxyResolution> {
    remaining(deadline)?;
    lookup(&ProxyResolver::default(), uri, deadline)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[test]
    fn nativeSimpleResolverAndBypassWithoutDiscovery() {
        let resolver = gio::SimpleProxyResolver::new(
            Some("http://fake:secret@proxy.invalid:3128"),
            ["bypass.invalid"],
        );
        let result = lookup(
            &resolver,
            "https://target.invalid/private",
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(result.candidates.len(), 1);
        assert_eq!(
            result.candidates[0].nativeUri,
            "http://fake:secret@proxy.invalid:3128"
        );
        assert!(!format!("{result:?}").contains("secret"));
        assert!(!format!("{:?}", result.candidates).contains("proxy.invalid"));
        let result = lookup(
            &resolver,
            "https://bypass.invalid/",
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(result.candidates[0].nativeUri, "direct://");
        let socks =
            gio::SimpleProxyResolver::new(Some("socks://proxy.invalid:1080"), Vec::<&str>::new());
        let result = lookup(
            &socks,
            "https://target.invalid/",
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(
            result
                .candidates
                .iter()
                .map(|value| value.nativeUri.as_str())
                .collect::<Vec<_>>(),
            vec![
                "socks5://proxy.invalid:1080",
                "socks4a://proxy.invalid:1080",
                "socks4://proxy.invalid:1080"
            ]
        );
        let error = lookup(
            &resolver,
            "private secret",
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(!error.to_string().contains("secret"));
        assert!(
            error
                .get_ref()
                .unwrap()
                .downcast_ref::<proxyResolutionError>()
                .is_some()
        );
        assert_eq!(
            lookup(
                &resolver,
                "https://target.invalid",
                Instant::now() - Duration::from_secs(1)
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::TimedOut
        );
    }
    #[test]
    fn nativeOrderBoundsAndErrorIdentityPreservedPrivately() {
        let input = vec![
            "socks5://one.invalid:1080".to_owned(),
            "direct://".to_owned(),
            "direct://".to_owned(),
        ];
        assert_eq!(
            candidates(input.clone())
                .unwrap()
                .iter()
                .map(|value| value.nativeUri.clone())
                .collect::<Vec<_>>(),
            input
        );
        assert!(candidates(Vec::<String>::new()).is_err());
        assert!(candidates(vec!["".into()]).is_err());
        assert!(candidates(vec!["x".repeat(65537)]).is_err());
        assert!(candidates(vec!["direct://".into(); 129]).is_err());
        assert!(candidates(vec!["x".repeat(65536); 5]).is_err());
        let error = nativeError(gio::glib::Error::new(
            gio::IOErrorEnum::Failed,
            "http://fake:secret@proxy.invalid",
        ));
        assert!(!error.to_string().contains("secret"));
        assert!(!format!("{error:?}").contains("proxy.invalid"));
        let native = error
            .get_ref()
            .unwrap()
            .downcast_ref::<proxyResolutionError>()
            .unwrap();
        assert!(!native.nativeDomain.is_empty());
        assert_eq!(native.nativeCode, 0);
    }
}
