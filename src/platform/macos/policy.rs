//! Bounded policy payload inside the calling app's native filter configuration.
#![allow(non_snake_case)]
use crate::control::flows::macosFilterPolicyUpdate;
use objc2::runtime::AnyObject;
use objc2_foundation::{NSData, NSMutableCopying, NSMutableDictionary, NSString, ns_string};
use objc2_network_extension::NEFilterProviderConfiguration;
use std::{io, ptr::NonNull};
pub(crate) fn write(
    configuration: &NEFilterProviderConfiguration,
    update: &macosFilterPolicyUpdate,
) -> io::Result<()> {
    let bytes = update.encode()?;
    let existing = unsafe { configuration.vendorConfiguration() };
    if existing.as_ref().is_some_and(|value| {
        value.count() > 65
            || (value.count() == 65
                && value
                    .objectForKey(ns_string!("org.unifinet.flowPolicy"))
                    .is_none())
    }) {
        return Err(invalid());
    }
    let values = existing
        .map(|value| value.mutableCopy())
        .unwrap_or_else(NSMutableDictionary::<NSString, AnyObject>::new);
    let data = NSData::with_bytes(&bytes);
    values.insert(ns_string!("org.unifinet.flowPolicy"), &data);
    unsafe {
        configuration.setVendorConfiguration(Some(&values));
    }
    Ok(())
}
pub(crate) fn read(
    configuration: &NEFilterProviderConfiguration,
    expectedProvider: &str,
) -> io::Result<(Vec<u8>, macosFilterPolicyUpdate)> {
    let identifier =
        unsafe { configuration.filterDataProviderBundleIdentifier() }.ok_or_else(invalid)?;
    if identifier.length() > 255
        || identifier.to_string() != expectedProvider
        || unsafe {
            configuration.filterPackets()
                || configuration
                    .filterPacketProviderBundleIdentifier()
                    .is_some()
                || !configuration.filterSockets()
        }
    {
        return Err(invalid());
    }
    let values = unsafe { configuration.vendorConfiguration() }.ok_or_else(invalid)?;
    if values.count() > 65 {
        return Err(invalid());
    }
    let value = values
        .objectForKey(ns_string!("org.unifinet.flowPolicy"))
        .ok_or_else(invalid)?;
    let data = value.downcast_ref::<NSData>().ok_or_else(invalid)?;
    let length = data.length();
    if !(18..=5650).contains(&length) {
        return Err(invalid());
    }
    let mut bytes = vec![0u8; length];
    // Copy into owned bounded storage; never borrow a possibly mutable native data pointer.
    unsafe {
        data.getBytes_length(NonNull::new(bytes.as_mut_ptr().cast()).unwrap(), length);
    }
    let update = macosFilterPolicyUpdate::decode(&bytes)?;
    Ok((bytes, update))
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Managed filter policy unavailable or outside bounded scope",
    )
}

#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn nativeEnvelopePreservesUnrelatedKeysAndCanUpdateAtItsLimit() {
        let configuration = unsafe { NEFilterProviderConfiguration::new() };
        unsafe {
            configuration
                .setFilterDataProviderBundleIdentifier(Some(ns_string!("org.example.filter")));
            configuration.setFilterSockets(true);
        }
        let values = NSMutableDictionary::<NSString, AnyObject>::new();
        for index in 0..64 {
            values.insert(
                &*NSString::from_str(&format!("other{index}")),
                ns_string!("preserved"),
            );
        }
        unsafe {
            configuration.setVendorConfiguration(Some(&values));
        }
        for revision in [1, 2] {
            let update = macosFilterPolicyUpdate::revoke { revision };
            write(&configuration, &update).unwrap();
            assert_eq!(
                unsafe { configuration.vendorConfiguration() }
                    .unwrap()
                    .count(),
                65
            );
            let (_, received) = read(&configuration, "org.example.filter").unwrap();
            assert_eq!(received.revision(), revision);
        }
        assert!(read(&configuration, "org.foreign.filter").is_err());
        unsafe {
            configuration.setFilterPackets(true);
        }
        assert!(read(&configuration, "org.example.filter").is_err());
        unsafe {
            configuration.setFilterPackets(false);
        }
        values.insert(
            ns_string!("org.unifinet.flowPolicy"),
            ns_string!("wrong native type"),
        );
        unsafe {
            configuration.setVendorConfiguration(Some(&values));
        }
        assert!(read(&configuration, "org.example.filter").is_err());
    }
}
