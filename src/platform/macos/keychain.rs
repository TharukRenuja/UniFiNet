#![allow(non_snake_case)]
use crate::control::keychain::{keychainScope, keychainStatus};
use core_foundation::{
    base::{CFGetTypeID, CFType, CFTypeRef, TCFType},
    boolean::CFBoolean,
    data::{CFData, CFDataGetTypeID},
    dictionary::CFDictionary,
    string::{CFString, CFStringRef},
};
use security_framework_sys::{
    access_control::kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
    base::{errSecAuthFailed, errSecDuplicateItem, errSecItemNotFound, errSecParam},
    item::{
        kSecAttrAccessGroup, kSecAttrAccount, kSecAttrService, kSecAttrSynchronizable, kSecClass,
        kSecClassGenericPassword, kSecMatchLimit, kSecReturnData, kSecUseAuthenticationUI,
        kSecUseDataProtectionKeychain, kSecValueData,
    },
    keychain_item::{SecItemAdd, SecItemCopyMatching, SecItemDelete},
};
use std::{io, ptr, sync::Arc};
use zeroize::Zeroizing;
// Public SecItem.h constants absent from the locked low-level crate's exports.
unsafe extern "C" {
    static kSecAttrAccessible: CFStringRef;
    static kSecUseAuthenticationUIFail: CFStringRef;
    static kSecMatchLimitOne: CFStringRef;
}
#[allow(non_upper_case_globals)]
fn status(status: i32) -> io::Result<()> {
    if status == 0 {
        return Ok(());
    }
    let kind = match status {
        errSecDuplicateItem => io::ErrorKind::AlreadyExists,
        errSecItemNotFound => io::ErrorKind::NotFound,
        errSecParam => io::ErrorKind::InvalidInput,
        // errSecInteractionNotAllowed and errSecMissingEntitlement from public SecBase.h.
        errSecAuthFailed | -25308 | -34018 => io::ErrorKind::PermissionDenied,
        _ => io::ErrorKind::Other,
    };
    Err(io::Error::new(
        kind,
        keychainStatus {
            nativeStatus: status,
        },
    ))
}
fn value(key: CFStringRef, value: CFType) -> (CFString, CFType) {
    (unsafe { CFString::wrap_under_get_rule(key) }, value)
}
fn string(value: CFStringRef) -> CFType {
    unsafe { CFString::wrap_under_get_rule(value) }.into_CFType()
}
fn query(scope: &keychainScope) -> Vec<(CFString, CFType)> {
    unsafe {
        vec![
            value(kSecClass, string(kSecClassGenericPassword)),
            value(
                kSecAttrAccessGroup,
                CFString::new(&scope.accessGroup).into_CFType(),
            ),
            value(kSecAttrService, CFString::new(&scope.service).into_CFType()),
            value(kSecAttrAccount, CFString::new(&scope.account).into_CFType()),
            value(
                kSecUseDataProtectionKeychain,
                CFBoolean::true_value().into_CFType(),
            ),
            value(
                kSecAttrSynchronizable,
                CFBoolean::false_value().into_CFType(),
            ),
            value(
                kSecAttrAccessible,
                string(kSecAttrAccessibleWhenUnlockedThisDeviceOnly),
            ),
            value(kSecUseAuthenticationUI, string(kSecUseAuthenticationUIFail)),
        ]
    }
}
pub(crate) fn create(scope: &keychainScope, key: &[u8; 32]) -> io::Result<()> {
    let mut keyBuffer = Arc::new(Zeroizing::new([0; 32]));
    Arc::get_mut(&mut keyBuffer).unwrap().copy_from_slice(key);
    // CFData's allocator retains the zeroizing allocation if native code retains its data.
    let data = CFData::from_arc(keyBuffer);
    let mut parameters = query(scope);
    parameters.push(value(unsafe { kSecValueData }, data.into_CFType()));
    let parameters = CFDictionary::from_CFType_pairs(&parameters);
    status(unsafe { SecItemAdd(parameters.as_concrete_TypeRef(), ptr::null_mut()) })
}
pub(crate) fn read(scope: &keychainScope) -> io::Result<Zeroizing<[u8; 32]>> {
    let mut parameters = query(scope);
    unsafe {
        parameters.push(value(kSecReturnData, CFBoolean::true_value().into_CFType()));
        parameters.push(value(kSecMatchLimit, string(kSecMatchLimitOne)));
    }
    let parameters = CFDictionary::from_CFType_pairs(&parameters);
    let mut result: CFTypeRef = ptr::null();
    let nativeStatus =
        unsafe { SecItemCopyMatching(parameters.as_concrete_TypeRef(), &mut result) };
    let result = if result.is_null() {
        None
    } else {
        Some(unsafe { CFType::wrap_under_create_rule(result) })
    };
    status(nativeStatus)?;
    let result = result.ok_or_else(invalid)?;
    if unsafe { CFGetTypeID(result.as_CFTypeRef()) } != unsafe { CFDataGetTypeID() } {
        return Err(invalid());
    }
    let data = unsafe { CFData::wrap_under_get_rule(result.as_CFTypeRef().cast()) };
    if data.len() != 32 {
        return Err(invalid());
    }
    let mut output = Zeroizing::new([0; 32]);
    output.copy_from_slice(data.bytes());
    Ok(output)
}
pub(crate) fn delete(scope: &keychainScope) -> io::Result<()> {
    let parameters = CFDictionary::from_CFType_pairs(&query(scope));
    status(unsafe { SecItemDelete(parameters.as_concrete_TypeRef()) })
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid native policy key record",
    )
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn nativeErrorsKeepCodesWithoutScopeOrSecret() {
        for (code, kind) in [
            (errSecDuplicateItem, io::ErrorKind::AlreadyExists),
            (errSecItemNotFound, io::ErrorKind::NotFound),
            (-25308, io::ErrorKind::PermissionDenied),
            (-34018, io::ErrorKind::PermissionDenied),
        ] {
            let error = status(code).unwrap_err();
            assert_eq!(error.kind(), kind);
            assert_eq!(
                error
                    .get_ref()
                    .unwrap()
                    .downcast_ref::<keychainStatus>()
                    .unwrap()
                    .nativeStatus,
                code
            );
            assert_eq!(error.to_string(), "Native policy keychain operation failed");
        }
    }
}
