//! Public SystemConfiguration Dynamic Store DNS records, not private dnsinfo APIs.
#![allow(non_snake_case)]
use super::model::{parseAddress, parseInterface};
use crate::system::dns::{dnsConfiguration, dnsDomain, dnsDomainRole, dnsProviderError, dnsServer};
use std::{ffi::CString, io, ptr};
use system_configuration::{
    core_foundation::{
        array::CFArray,
        base::{CFType, TCFType},
        dictionary::CFDictionary,
        number::CFNumber,
        string::CFString,
    },
    dynamic_store::SCDynamicStoreBuilder,
    sys::{dynamic_store::SCDynamicStoreCopyMultiple, libc::if_nametoindex},
};

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCError() -> i32;
}
fn nativeError() -> io::Error {
    io::Error::other(dnsProviderError {
        provider: "macosDynamicStore",
        nativeCode: unsafe { SCError() },
    })
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(crate) fn getDnsServiceOrder() -> io::Result<Option<Vec<String>>> {
    use system_configuration::sys::{network_configuration::*, preferences::SCPreferencesCreate};
    let name = CFString::new("unifinet");
    let preferences =
        unsafe { SCPreferencesCreate(ptr::null(), name.as_concrete_TypeRef(), ptr::null()) };
    if preferences.is_null() {
        return Err(nativeError());
    }
    let preferences = unsafe { CFType::wrap_under_create_rule(preferences) };
    let set = unsafe { SCNetworkSetCopyCurrent(preferences.as_CFTypeRef()) };
    if set.is_null() {
        return Ok(None);
    }
    let set = unsafe { CFType::wrap_under_create_rule(set) };
    let order = unsafe { SCNetworkSetGetServiceOrder(set.as_CFTypeRef()) };
    if order.is_null() {
        return Ok(None);
    }
    let order: CFArray = unsafe { CFArray::wrap_under_get_rule(order) };
    if order.len() > 4096 {
        return Err(invalid("Service order exceeds limit"));
    }
    let mut result = Vec::new();
    for pointer in order.iter() {
        let value = string(&unsafe { CFType::wrap_under_get_rule(*pointer) }, 255)?;
        if value.is_empty() || result.contains(&value) {
            return Err(invalid("Invalid or duplicate service identifier"));
        }
        result.push(value);
    }
    Ok(Some(result))
}
fn interfaceIndex(name: &str) -> io::Result<u32> {
    let name =
        CString::new(name).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let index = unsafe { if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(index)
}
fn property(dictionary: &CFDictionary, name: &str) -> Option<CFType> {
    dictionary
        .find(CFString::new(name).as_CFTypeRef())
        .map(|value| unsafe { CFType::wrap_under_get_rule(*value) })
}
fn string(value: &CFType, limit: isize) -> io::Result<String> {
    let value = value
        .downcast::<CFString>()
        .ok_or_else(|| invalid("Expected DNS string property"))?;
    if value.char_len() > limit {
        return Err(invalid("Configured DNS string exceeds limit"));
    }
    let text = value.to_string();
    if text.contains('\0') {
        return Err(invalid("NUL in configured DNS string"));
    }
    Ok(text)
}
fn strings(dictionary: &CFDictionary, name: &str) -> io::Result<Vec<String>> {
    let Some(value) = property(dictionary, name) else {
        return Ok(vec![]);
    };
    let values = value
        .downcast::<CFArray>()
        .ok_or_else(|| invalid("Expected DNS array property"))?;
    if values.len() > 16384 {
        return Err(invalid("Configured DNS array exceeds limit"));
    }
    values
        .iter()
        .map(|pointer| {
            let value = unsafe { CFType::wrap_under_get_rule(*pointer) };
            string(&value, 255)
        })
        .collect()
}
fn decodeRecord(
    snapshot: &mut dnsConfiguration,
    scope: String,
    dictionary: CFDictionary,
) -> io::Result<()> {
    let index = property(&dictionary, "InterfaceName")
        .map(|value| string(&value, 255).and_then(|name| parseInterface(&name, interfaceIndex)))
        .transpose()?
        .flatten();
    let port = property(&dictionary, "ServerPort")
        .map(|value| {
            let value = value
                .downcast::<CFNumber>()
                .and_then(|number| number.to_i64())
                .ok_or_else(|| invalid("Invalid configured DNS port property"))?;
            u16::try_from(value).map_err(|_| invalid("Configured DNS port out of range"))
        })
        .transpose()?;
    for text in strings(&dictionary, "ServerAddresses")? {
        if snapshot.servers.len() >= 16384 {
            return Err(invalid("Configured DNS server count exceeds limit"));
        }
        let (address, scopeId) = parseAddress(&text, interfaceIndex)?;
        snapshot.servers.push(dnsServer {
            providerScope: Some(scope.clone()),
            interfaceIndex: index,
            address,
            scopeId,
            port,
            tlsServerName: None,
        });
    }
    let mut domains = Vec::new();
    if let Some(value) = property(&dictionary, "DomainName") {
        domains.push((string(&value, 255)?, dnsDomainRole::defaultDomain));
    }
    domains.extend(
        strings(&dictionary, "SearchDomains")?
            .into_iter()
            .map(|name| (name, dnsDomainRole::search)),
    );
    domains.extend(
        strings(&dictionary, "SupplementalMatchDomains")?
            .into_iter()
            .map(|name| (name, dnsDomainRole::supplementalMatch)),
    );
    for (name, role) in domains {
        if snapshot.domains.len() >= 16384 {
            return Err(invalid("Configured DNS domain count exceeds limit"));
        }
        snapshot.domains.push(dnsDomain {
            providerScope: Some(scope.clone()),
            interfaceIndex: index,
            name,
            role,
            routeOnly: if role == dnsDomainRole::search {
                Some(false)
            } else {
                None
            },
        });
    }
    Ok(())
}

pub(crate) fn getDnsConfiguration() -> io::Result<dnsConfiguration> {
    let store = SCDynamicStoreBuilder::new("unifinet")
        .build()
        .ok_or_else(nativeError)?;
    let patterns = CFArray::from_CFTypes(&[CFString::new(
        "^(State|Setup):/Network/(Global|Service/[^/]+)/DNS$",
    )]);
    let reference = unsafe {
        SCDynamicStoreCopyMultiple(
            store.as_concrete_TypeRef(),
            ptr::null(),
            patterns.as_concrete_TypeRef(),
        )
    };
    if reference.is_null() {
        return Err(nativeError());
    }
    let values: CFDictionary = unsafe { CFDictionary::wrap_under_create_rule(reference) };
    if values.len() > 16384 {
        return Err(invalid(
            "Configured DNS provider record count exceeds limit",
        ));
    }
    let (keys, dictionaries) = values.get_keys_and_values();
    let mut entries = keys
        .into_iter()
        .zip(dictionaries)
        .map(|(key, value)| {
            let key = string(&unsafe { CFType::wrap_under_get_rule(key) }, 4096)?;
            let dictionary = unsafe { CFType::wrap_under_get_rule(value) }
                .downcast::<CFDictionary>()
                .ok_or_else(|| invalid("Expected DNS provider dictionary"))?;
            Ok((key, dictionary))
        })
        .collect::<io::Result<Vec<_>>>()?;
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    let mut snapshot = dnsConfiguration {
        provider: "macosDynamicStore",
        servers: vec![],
        fallbackServers: None,
        domains: vec![],
    };
    for (scope, dictionary) in entries {
        decodeRecord(&mut snapshot, scope, dictionary)?;
    }
    Ok(snapshot)
}
