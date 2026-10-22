//! Active CoreWLAN scans; identities copied only by the separate results operation.
#![allow(non_snake_case)]
use super::{cachedCount, decodeName};
use crate::system::{timeout::remaining, wifi::macosScanErrorDomain};
use std::{io, time::Instant};
fn validateTarget(name: &str) -> io::Result<()> {
    decodeName(&name.encode_utf16().take(256).collect::<Vec<_>>())
        .map(|_| ())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Invalid CoreWLAN scan target"))
}
#[allow(non_camel_case_types)]
fn finish<valueType>(
    result: io::Result<valueType>,
    deadline: Instant,
    attempted: bool,
    nativeError: Option<(macosScanErrorDomain, i64)>,
) -> io::Result<valueType> {
    remaining(deadline).and(result).map_err(|error| {
        io::Error::new(
            error.kind(),
            crate::system::wifi::macosScanError {
                submissionAttempted: attempted,
                nativeDomain: nativeError.map(|value| value.0),
                nativeCode: nativeError.map(|value| value.1),
            },
        )
    })
}
#[cfg(target_os = "macos")]
fn classifyDomain(domain: &objc2_foundation::NSString) -> macosScanErrorDomain {
    use objc2_foundation::{NSCocoaErrorDomain, NSOSStatusErrorDomain, NSPOSIXErrorDomain};
    if domain.isEqualToString(unsafe { objc2_core_wlan::CWErrorDomain }) {
        macosScanErrorDomain::coreWlan
    } else if domain.isEqualToString(unsafe { NSPOSIXErrorDomain }) {
        macosScanErrorDomain::posix
    } else if domain.isEqualToString(unsafe { NSOSStatusErrorDomain }) {
        macosScanErrorDomain::osStatus
    } else if domain.isEqualToString(unsafe { NSCocoaErrorDomain }) {
        macosScanErrorDomain::cocoa
    } else {
        macosScanErrorDomain::other
    }
}
#[cfg(target_os = "macos")]
fn scanNative(
    deadline: Instant,
    name: &str,
    attempted: &mut bool,
    nativeError: &mut Option<(macosScanErrorDomain, i64)>,
) -> io::Result<(
    crate::system::wifi::macosScanReceipt,
    objc2::rc::Retained<objc2_foundation::NSSet<objc2_core_wlan::CWNetwork>>,
)> {
    validateTarget(name)?;
    let interfaces = super::nativeInterfaces(deadline)?;
    let count = super::interfaceCount(interfaces.count())?;
    let mut selected = None;
    for index in 0..count {
        remaining(deadline)?;
        let interface = interfaces.objectAtIndex(index);
        let nativeName = unsafe { interface.interfaceName() }
            .ok_or_else(|| super::invalid("CoreWLAN returned no interface name"))?;
        let candidate = decodeName(&super::copyUnits(&nativeName, 255)?)?;
        if candidate == name {
            if selected.is_some() {
                return Err(super::invalid("Ambiguous CoreWLAN scan interface"));
            }
            selected = Some(interface);
        }
    }
    let interface = selected.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "CoreWLAN scan interface is not current",
        )
    })?;
    remaining(deadline)?;
    *attempted = true;
    let networks = unsafe { interface.scanForNetworksWithSSID_includeHidden_error(None, false) }
        .map_err(|error| {
            *nativeError = Some((classifyDomain(&error.domain()), error.code() as i64));
            io::Error::other("CoreWLAN native scan failed")
        })?;
    remaining(deadline)?;
    let returnedNetworkCount = networks.count();
    cachedCount(returnedNetworkCount, 0)?;
    Ok((
        crate::system::wifi::macosScanReceipt {
            interfaceName: name.to_owned(),
            returnedNetworkCount,
        },
        networks,
    ))
}
#[cfg(target_os = "macos")]
pub(crate) fn requestScan(
    deadline: Instant,
    name: &str,
) -> io::Result<crate::system::wifi::macosScanReceipt> {
    let mut attempted = false;
    let mut nativeError = None;
    let result = objc2::rc::autoreleasepool(|_| {
        scanNative(deadline, name, &mut attempted, &mut nativeError).map(|(receipt, _)| receipt)
    });
    finish(result, deadline, attempted, nativeError)
}
#[cfg(target_os = "macos")]
pub(crate) fn scanNetworks(
    deadline: Instant,
    name: &str,
    maxRecords: usize,
) -> io::Result<crate::system::wifi::macosWifiScanSnapshot> {
    let mut attempted = false;
    let mut nativeError = None;
    let result = objc2::rc::autoreleasepool(|_| {
        let (receipt, networks) = scanNative(deadline, name, &mut attempted, &mut nativeError)?;
        let (take, truncated) = cachedCount(receipt.returnedNetworkCount, maxRecords)?;
        let mut records = Vec::with_capacity(take);
        let mut copiedBytes = 0;
        for network in networks.iter().take(take) {
            records.push(super::copyNetwork(
                &network,
                name,
                deadline,
                &mut copiedBytes,
            )?);
        }
        remaining(deadline)?;
        Ok(crate::system::wifi::macosWifiScanSnapshot {
            receipt,
            records,
            truncated,
        })
    });
    finish(result, deadline, attempted, nativeError)
}
#[cfg(test)]
#[path = "../../../tests/support/macos-scan.rs"]
mod checks;
