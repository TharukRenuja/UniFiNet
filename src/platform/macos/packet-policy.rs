//! Bounded policy payload inside the calling app's native filter configuration.
#![allow(non_snake_case)]
use crate::control::packetPolicy::packetQuotaUpdate;
use objc2::runtime::AnyObject;
use objc2_foundation::{NSData, NSMutableCopying, NSMutableDictionary, NSString, ns_string};
use objc2_network_extension::NEFilterProviderConfiguration;
use std::{io, ptr::NonNull};
pub(crate) fn write(
    configuration: &NEFilterProviderConfiguration,
    update: &packetQuotaUpdate,
) -> io::Result<()> {
    let bytes = update.encode();
    let existing = unsafe { configuration.vendorConfiguration() };
    if existing.as_ref().is_some_and(|value| {
        value.count() > 65
            || (value.count() == 65
                && value
                    .objectForKey(ns_string!("org.unifinet.packetQuotaPolicy"))
                    .is_none())
    }) {
        return Err(invalid());
    }
    let values = existing
        .map(|value| value.mutableCopy())
        .unwrap_or_else(NSMutableDictionary::<NSString, AnyObject>::new);
    let data = NSData::with_bytes(&bytes);
    values.insert(ns_string!("org.unifinet.packetQuotaPolicy"), &data);
    unsafe {
        configuration.setVendorConfiguration(Some(&values));
    }
    Ok(())
}
pub(crate) fn read(
    configuration: &NEFilterProviderConfiguration,
    expectedProvider: &str,
) -> io::Result<(Vec<u8>, packetQuotaUpdate)> {
    let identifier =
        unsafe { configuration.filterPacketProviderBundleIdentifier() }.ok_or_else(invalid)?;
    if identifier.length() > 255
        || identifier.to_string() != expectedProvider
        || unsafe {
            !configuration.filterPackets()
                || configuration.filterDataProviderBundleIdentifier().is_some()
                || configuration.filterSockets()
        }
    {
        return Err(invalid());
    }
    let values = unsafe { configuration.vendorConfiguration() }.ok_or_else(invalid)?;
    if values.count() > 65 {
        return Err(invalid());
    }
    let value = values
        .objectForKey(ns_string!("org.unifinet.packetQuotaPolicy"))
        .ok_or_else(invalid)?;
    let data = value.downcast_ref::<NSData>().ok_or_else(invalid)?;
    let length = data.length();
    if !(20..=7220).contains(&length) {
        return Err(invalid());
    }
    let mut bytes = vec![0u8; length];
    // Copy into owned bounded storage; never borrow a possibly mutable native data pointer.
    unsafe {
        data.getBytes_length(NonNull::new(bytes.as_mut_ptr().cast()).unwrap(), length);
    }
    let update = packetQuotaUpdate::decode(&bytes)?;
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
                .setFilterPacketProviderBundleIdentifier(Some(ns_string!("org.example.filter")));
            configuration.setFilterPackets(true);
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
            let update = packetQuotaUpdate::revoke(revision).unwrap();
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
        let rate = crate::control::packetPolicy::packetRate::new(
            1024,
            4,
            4096,
            std::time::Duration::from_secs(1),
        )
        .unwrap();
        let paced = packetQuotaUpdate::publishPaced(3, &[], rate.clone()).unwrap();
        write(&configuration, &paced).unwrap();
        let (record, received) = read(&configuration, "org.example.filter").unwrap();
        assert_eq!(record, paced.encode());
        assert_eq!(received.pacing(), Some(&rate));
        assert!(read(&configuration, "org.foreign.filter").is_err());
        unsafe {
            configuration.setFilterSockets(true);
        }
        assert!(read(&configuration, "org.example.filter").is_err());
        unsafe {
            configuration.setFilterSockets(false);
        }
        unsafe {
            configuration.setFilterPackets(false);
        }
        assert!(read(&configuration, "org.example.filter").is_err());
        unsafe {
            configuration.setFilterPackets(true);
            configuration.setFilterDataProviderBundleIdentifier(Some(ns_string!("org.other.data")));
        }
        assert!(read(&configuration, "org.example.filter").is_err());
        unsafe {
            configuration.setFilterDataProviderBundleIdentifier(None);
        }
        for length in [0, 19, 7221] {
            let malformed = NSMutableDictionary::<NSString, AnyObject>::new();
            malformed.insert(
                ns_string!("org.unifinet.packetQuotaPolicy"),
                &*NSData::with_bytes(&vec![0; length]),
            );
            unsafe {
                configuration.setVendorConfiguration(Some(&malformed));
            }
            assert!(read(&configuration, "org.example.filter").is_err());
        }
        values.insert(
            ns_string!("org.unifinet.packetQuotaPolicy"),
            ns_string!("wrong native type"),
        );
        unsafe {
            configuration.setVendorConfiguration(Some(&values));
        }
        assert!(read(&configuration, "org.example.filter").is_err());
    }
}
