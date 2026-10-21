//! Raw global Dynamic Store proxy evidence, not normalized/effective URL proxy policy.
#![allow(non_snake_case)]
use crate::system::{
    proxies::{macosProxyServer, macosProxySettings, nativeProxyConfiguration, proxyProviderError},
    timeout::remaining,
};
use std::{io, time::Instant};
use system_configuration::{
    core_foundation::{
        array::CFArray,
        base::{CFRange, CFType, TCFType},
        dictionary::CFDictionary,
        number::CFNumber,
        string::{CFString, CFStringGetCharacters},
    },
    dynamic_store::SCDynamicStoreBuilder,
};
#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCError() -> i32;
}
fn nativeError() -> io::Error {
    io::Error::other(proxyProviderError {
        provider: "macosDynamicStore",
        nativeCode: unsafe { SCError() },
    })
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn property(dictionary: &CFDictionary, name: &str) -> Option<CFType> {
    dictionary
        .find(CFString::new(name).as_CFTypeRef())
        .map(|pointer| unsafe { CFType::wrap_under_get_rule(*pointer) })
}
fn text(value: &CFType, limit: usize, budget: &mut usize) -> io::Result<String> {
    let value = value
        .downcast::<CFString>()
        .ok_or_else(|| invalid("Expected proxy string property"))?;
    let count =
        usize::try_from(value.char_len()).map_err(|_| invalid("Invalid proxy string length"))?;
    if count > limit || count > *budget {
        return Err(invalid("Proxy strings exceed UTF-16 unit limit"));
    }
    *budget -= count;
    let mut units = vec![0; count];
    unsafe {
        CFStringGetCharacters(
            value.as_concrete_TypeRef(),
            CFRange {
                location: 0,
                length: count as isize,
            },
            units.as_mut_ptr(),
        );
    }
    let result = String::from_utf16(&units).map_err(|_| invalid("Invalid proxy UTF-16 string"))?;
    if result.contains('\0') {
        return Err(invalid("NUL in proxy string"));
    }
    Ok(result)
}
fn string(dictionary: &CFDictionary, name: &str, budget: &mut usize) -> io::Result<Option<String>> {
    property(dictionary, name)
        .map(|value| text(&value, 32768, budget))
        .transpose()
}
fn number(dictionary: &CFDictionary, name: &str, maximum: i64) -> io::Result<Option<i64>> {
    property(dictionary, name)
        .map(|value| {
            let value = value
                .downcast::<CFNumber>()
                .ok_or_else(|| invalid("Expected numeric proxy property"))?;
            let integer = value
                .to_i64()
                .ok_or_else(|| invalid("Invalid numeric proxy property"))?;
            if integer < 0 || integer > maximum || value.to_f64() != Some(integer as f64) {
                return Err(invalid("Proxy number outside supported range"));
            }
            Ok(integer)
        })
        .transpose()
}
fn flag(dictionary: &CFDictionary, name: &str) -> io::Result<Option<bool>> {
    Ok(number(dictionary, name, 1)?.map(|value| value == 1))
}
fn translate(dictionary: &CFDictionary) -> io::Result<macosProxySettings> {
    if dictionary.len() > 128 {
        return Err(invalid("Proxy dictionary exceeds key limit"));
    }
    let mut budget = 128 * 1024;
    let mut known = Vec::new();
    let mut servers = Vec::new();
    for (protocol, enabled, host, port) in [
        ("http", "HTTPEnable", "HTTPProxy", "HTTPPort"),
        ("https", "HTTPSEnable", "HTTPSProxy", "HTTPSPort"),
        ("socks", "SOCKSEnable", "SOCKSProxy", "SOCKSPort"),
    ] {
        known.extend([enabled, host, port]);
        let server = macosProxyServer {
            protocol,
            enabled: flag(dictionary, enabled)?,
            host: string(dictionary, host, &mut budget)?,
            port: number(dictionary, port, 65535)?.map(|value| value as u16),
        };
        if server.enabled.is_some() || server.host.is_some() || server.port.is_some() {
            servers.push(server);
        }
    }
    let exceptions = property(dictionary, "ExceptionsList")
        .map(|value| {
            let values = value
                .downcast::<CFArray>()
                .ok_or_else(|| invalid("Expected proxy exceptions array"))?;
            if values.len() > 1024 {
                return Err(invalid("Proxy exception count exceeds limit"));
            }
            values
                .iter()
                .map(|pointer| {
                    text(
                        &unsafe { CFType::wrap_under_get_rule(*pointer) },
                        32768,
                        &mut budget,
                    )
                })
                .collect::<io::Result<Vec<_>>>()
        })
        .transpose()?;
    known.extend([
        "ExceptionsList",
        "ExcludeSimpleHostnames",
        "ProxyAutoConfigEnable",
        "ProxyAutoConfigURLString",
        "ProxyAutoConfigJavaScript",
        "ProxyAutoDiscoveryEnable",
    ]);
    let mut result = macosProxySettings {
        servers,
        autoConfigEnabled: flag(dictionary, "ProxyAutoConfigEnable")?,
        autoConfigUrl: string(dictionary, "ProxyAutoConfigURLString", &mut budget)?,
        autoConfigJavaScriptPresent: property(dictionary, "ProxyAutoConfigJavaScript").is_some(),
        autoDiscoveryEnabled: flag(dictionary, "ProxyAutoDiscoveryEnable")?,
        excludeSimpleHostnames: flag(dictionary, "ExcludeSimpleHostnames")?,
        exceptions,
        unhandledKeys: Vec::new(),
    };
    let (keys, _) = dictionary.get_keys_and_values();
    for pointer in keys {
        let key = text(
            &unsafe { CFType::wrap_under_get_rule(pointer) },
            255,
            &mut budget,
        )?;
        if !known.contains(&key.as_str()) {
            result.unhandledKeys.push(key);
        }
    }
    Ok(result)
}
pub(crate) fn readProxyConfiguration(deadline: Instant) -> io::Result<nativeProxyConfiguration> {
    remaining(deadline)?;
    let store = SCDynamicStoreBuilder::new("unifinet")
        .build()
        .ok_or_else(nativeError)?;
    remaining(deadline)?;
    // Public State key used by SCDynamicStoreKeyCreateProxies; avoid CopyProxies normalization.
    let value = store
        .get("State:/Network/Global/Proxies")
        .ok_or_else(nativeError)?;
    remaining(deadline)?;
    let dictionary = value
        .downcast_into::<CFDictionary>()
        .ok_or_else(|| invalid("Expected native proxy dictionary"))?;
    let settings = translate(&dictionary)?;
    remaining(deadline)?;
    Ok(nativeProxyConfiguration::macosDynamicStore { settings })
}
#[cfg(test)]
mod tests {
    use super::*;
    fn dictionary(pairs: &[(&str, CFType)]) -> CFDictionary {
        CFDictionary::from_CFType_pairs(
            &pairs
                .iter()
                .map(|(name, value)| (CFString::new(name), value.clone()))
                .collect::<Vec<_>>(),
        )
        .into_untyped()
    }
    #[test]
    fn rawFieldsKeepDisabledEmptyAndScopedUnknowns() {
        let value = dictionary(&[
            ("HTTPEnable", CFNumber::from(0).as_CFType()),
            ("HTTPProxy", CFString::new("private.invalid").as_CFType()),
            ("HTTPPort", CFNumber::from(0).as_CFType()),
            ("ProxyAutoConfigURLString", CFString::new("").as_CFType()),
            (
                "ExceptionsList",
                CFArray::<CFString>::from_CFTypes(&[]).as_CFType(),
            ),
            ("__SCOPED", dictionary(&[]).as_CFType()),
        ]);
        let result = translate(&value).unwrap();
        assert_eq!(result.servers.len(), 1);
        assert_eq!(result.servers[0].enabled, Some(false));
        assert_eq!(result.servers[0].host.as_deref(), Some("private.invalid"));
        assert_eq!(result.servers[0].port, Some(0));
        assert_eq!(result.autoConfigUrl.as_deref(), Some(""));
        assert_eq!(result.exceptions, Some(vec![]));
        assert_eq!(result.unhandledKeys, vec!["__SCOPED"]);
        assert!(!format!("{result:?}").contains("private.invalid"));
        let empty = translate(&dictionary(&[])).unwrap();
        assert!(empty.servers.is_empty());
        assert_eq!(empty.exceptions, None);
    }
    #[test]
    fn malformedTypesNumbersAndBudgetsFail() {
        for (key, value) in [
            ("HTTPEnable", CFString::new("1").as_CFType()),
            ("HTTPEnable", CFNumber::from(2).as_CFType()),
            ("HTTPPort", CFNumber::from(65536).as_CFType()),
            ("HTTPPort", CFNumber::from(-1).as_CFType()),
            ("HTTPPort", CFNumber::from(80.5f64).as_CFType()),
            ("HTTPProxy", CFNumber::from(1).as_CFType()),
            ("HTTPProxy", CFString::new("bad\0host").as_CFType()),
            ("HTTPProxy", CFString::new(&"x".repeat(32769)).as_CFType()),
            ("ExceptionsList", CFString::new("wrong").as_CFType()),
            (
                "ExceptionsList",
                CFArray::from_CFTypes(&[CFNumber::from(1)]).as_CFType(),
            ),
        ] {
            assert!(translate(&dictionary(&[(key, value)])).is_err(), "{key}");
        }
        let values = vec![CFString::new("x"); 1025];
        assert!(
            translate(&dictionary(&[(
                "ExceptionsList",
                CFArray::from_CFTypes(&values).as_CFType()
            )]))
            .is_err()
        );
        let pairs = (0..129)
            .map(|index| (CFString::new(&format!("unknown{index}")), CFNumber::from(0)))
            .collect::<Vec<_>>();
        assert!(translate(&CFDictionary::from_CFType_pairs(&pairs).into_untyped()).is_err());
    }
}
