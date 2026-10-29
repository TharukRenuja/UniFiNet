//! Owned, unactivated XPC objects with fixed native signing policy; not an export service.
#![allow(non_snake_case)]
use crate::protocols::xpc::{macosXpcIdentity, macosXpcScope, validateService};
use objc2::{AnyThread, ClassType, rc::Retained, sel};
use objc2_foundation::{NSString, NSXPCConnection, NSXPCConnectionOptions, NSXPCListener};
use std::io;
/// Creates an unactivated connection with peer signing enforcement installed exactly once.
/// Runtime support is checked before allocation; no PID/path fallback. The host must configure
/// interfaces and error handlers, activate explicitly, and invalidate when finished. Never call
/// setCodeSigningRequirement again. This is not a completed handshake or user/action admission.
pub fn newMacosXpcConnection(
    service: &str,
    scope: macosXpcScope,
    peer: &macosXpcIdentity,
) -> io::Result<Retained<NSXPCConnection>> {
    validateService(service)?;
    if NSXPCConnection::class()
        .instance_method(sel!(setCodeSigningRequirement:))
        .is_none()
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Native XPC signing enforcement unavailable",
        ));
    }
    let options = match scope {
        macosXpcScope::user => NSXPCConnectionOptions::empty(),
        macosXpcScope::system => NSXPCConnectionOptions::Privileged,
    };
    let connection = NSXPCConnection::initWithMachServiceName_options(
        NSXPCConnection::alloc(),
        &NSString::from_str(service),
        options,
    );
    connection.setCodeSigningRequirement(&NSString::from_str(peer.requirement()));
    Ok(connection)
}
/// Creates an unactivated Mach-service listener with native incoming signing checks installed.
/// No launchd service/entitlement/port is provisioned. The host must retain/configure its delegate,
/// authorize user/actions before exporting sensitive methods, activate and invalidate explicitly.
/// Native rejection precedes delegate admission; signature checks do not imply user authorization.
pub fn newMacosXpcListener(
    service: &str,
    peer: &macosXpcIdentity,
) -> io::Result<Retained<NSXPCListener>> {
    validateService(service)?;
    if NSXPCListener::class()
        .instance_method(sel!(setConnectionCodeSigningRequirement:))
        .is_none()
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Native listener signing enforcement unavailable",
        ));
    }
    let listener = NSXPCListener::initWithMachServiceName(
        NSXPCListener::alloc(),
        &NSString::from_str(service),
    );
    listener.setConnectionCodeSigningRequirement(&NSString::from_str(peer.requirement()));
    Ok(listener)
}
objc2::extern_protocol!(
    /// Typed native request selector. Call newMacosReportInterfaces before adopting this protocol.
    ///
    /// # Safety
    /// Implementers must treat IDs/limits as untrusted and admit the signing-bound native caller
    /// before draining data; callbacks and exported-object lifetimes require host supervision.
    #[allow(non_camel_case_types)]
    #[name = "unifinetReportRequests1"]
    pub unsafe trait macosReportRequests {
        #[unsafe(method(requestReports:limit:))]
        fn requestReports(&self, requestId: u64, limit: u32);
    }
);
objc2::extern_protocol!(
    /// Typed native response selector. No reply block or arbitrary decoded object is accepted.
    ///
    /// # Safety
    /// Implementers must correlate request IDs, reject unknown status/inconsistent data, bound
    /// native data before copying, and supervise callback/connection lifetimes.
    #[allow(non_camel_case_types)]
    #[name = "unifinetReportResponses1"]
    pub unsafe trait macosReportResponses {
        #[unsafe(method(deliverReports:status:data:))]
        fn deliverReports(
            &self,
            requestId: u64,
            status: u32,
            data: Option<&objc2_foundation::NSData>,
        );
    }
);
/// Native one-way request and response interfaces. No endpoint, activation or admission is supplied.
/// Protocol names are reserved to this crate; definitions are compiled by the Apple SDK.
#[allow(non_camel_case_types)]
pub struct macosReportInterfaces {
    pub requests: Retained<objc2_foundation::NSXPCInterface>,
    pub responses: Retained<objc2_foundation::NSXPCInterface>,
}
unsafe extern "C" {
    fn unifinetReportRequestsProtocol() -> *const objc2::runtime::AnyProtocol;
    fn unifinetReportResponsesProtocol() -> *const objc2::runtime::AnyProtocol;
}
/// Uses Clang-emitted request/response protocols, including Foundation's extended metadata.
/// Only the response's data argument receives the NSData class whitelist. Hosts must validate
/// IDs/status/limits and bind both directions to the intended signing-checked connection.
pub fn newMacosReportInterfaces() -> io::Result<macosReportInterfaces> {
    use objc2::ProtocolType;
    use objc2_foundation::{NSData, NSSet, NSXPCInterface};
    // Native functions return process-lifetime protocol objects, never owned references.
    let requestsProtocol = unsafe { unifinetReportRequestsProtocol().as_ref() }
        .ok_or_else(|| io::Error::other("Native request protocol missing"))?;
    let responsesProtocol = unsafe { unifinetReportResponsesProtocol().as_ref() }
        .ok_or_else(|| io::Error::other("Native response protocol missing"))?;
    if <dyn macosReportRequests>::protocol() != Some(requestsProtocol)
        || <dyn macosReportResponses>::protocol() != Some(responsesProtocol)
    {
        return Err(io::Error::other(
            "Typed report protocols do not match native metadata",
        ));
    }
    let requests = unsafe { NSXPCInterface::interfaceWithProtocol(requestsProtocol) };
    let responses = unsafe { NSXPCInterface::interfaceWithProtocol(responsesProtocol) };
    let classes = NSSet::from_slice(&[NSData::class()]);
    unsafe {
        responses.setClasses_forSelector_argumentIndex_ofReply(
            &classes,
            sel!(deliverReports:status:data:),
            2,
            false,
        );
    }
    Ok(macosReportInterfaces {
        requests,
        responses,
    })
}
#[cfg(feature = "macosFilter")]
#[path = "client.rs"]
mod client;
#[cfg(feature = "macosFilter")]
#[path = "ownership.rs"]
mod ownership;
#[cfg(feature = "macosFilter")]
pub use client::{macosReportClient, newMacosReportClient};
#[cfg(feature = "macosFilter")]
#[path = "server.rs"]
mod server;
#[cfg(feature = "macosFilter")]
pub use server::{macosReportServer, newMacosReportServer};
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn reportInterfacesWhitelistOnlyTheDataArgumentAndReuseOwnedProtocols() {
        use objc2::ProtocolType;
        use objc2_foundation::NSData;
        let first = newMacosReportInterfaces().unwrap();
        assert_eq!(
            &*unsafe { first.requests.protocol() },
            <dyn macosReportRequests>::protocol().unwrap()
        );
        assert_eq!(
            &*unsafe { first.responses.protocol() },
            <dyn macosReportResponses>::protocol().unwrap()
        );
        let second = newMacosReportInterfaces().unwrap();
        let classes = unsafe {
            first.responses.classesForSelector_argumentIndex_ofReply(
                sel!(deliverReports:status:data:),
                2,
                false,
            )
        };
        assert_eq!(classes.count(), 1);
        assert!(classes.containsObject(NSData::class()));
        assert_eq!(unsafe { first.requests.protocol() }, unsafe {
            second.requests.protocol()
        });
        assert_ne!(unsafe { first.requests.protocol() }, unsafe {
            first.responses.protocol()
        });
    }
    #[test]
    fn setupStaysUnactivatedAndRejectsUnsupportedRuntime() {
        let policy =
            crate::protocols::xpc::newMacosXpcIdentity("AB12CD34EF", "org.unifinet.validation")
                .unwrap();
        for scope in [macosXpcScope::user, macosXpcScope::system] {
            let result = newMacosXpcConnection("org.unifinet.validation", scope, &policy);
            if NSXPCConnection::class()
                .instance_method(sel!(setCodeSigningRequirement:))
                .is_some()
            {
                result.unwrap().invalidate();
            } else {
                assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::Unsupported));
            }
        }
        let result = newMacosXpcListener("org.unifinet.validation", &policy);
        if NSXPCListener::class()
            .instance_method(sel!(setConnectionCodeSigningRequirement:))
            .is_some()
        {
            result.unwrap().invalidate();
        } else {
            assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::Unsupported));
        }
        assert!(
            matches!(newMacosXpcConnection("bad/name", macosXpcScope::user, &policy), Err(error) if error.kind() == io::ErrorKind::InvalidInput)
        );
    }
}
