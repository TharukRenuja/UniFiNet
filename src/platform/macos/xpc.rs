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
#[cfg(test)]
mod checks {
    use super::*;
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
