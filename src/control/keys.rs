//! Account-bound wrapping of a dedicated policy key, without file storage or authentication UI.
#![allow(non_snake_case)]
use std::io;
use zeroize::Zeroizing;

/// Protects a caller-generated uniform random 32-byte key using the native account context.
/// Binding must identify a trusted authority/profile and must not come from ciphertext claims.
/// Windows uses current-user DPAPI with UI forbidden, never machine-wide protection.
/// This does not isolate callers running under the same account or privileged malware.
/// Windows may access or initialize OS-managed DPAPI profile state; host files are not written.
/// The returned opaque blob is not a named keychain item and must be stored separately by host.
/// Other platforms return Unsupported without invoking native cryptography.
pub fn protectPolicyKey(key: &[u8; 32], trustedBinding: &[u8]) -> io::Result<Vec<u8>> {
    validateBinding(trustedBinding)?;
    #[cfg(target_os = "windows")]
    {
        let record = encodeKey(key, trustedBinding);
        let protected = crate::platform::policyKey::protect(&record, &entropy(trustedBinding))?;
        if protected.is_empty() || protected.len() > 65531 {
            return Err(invalidData());
        }
        let mut output = Vec::with_capacity(5 + protected.len());
        output.extend_from_slice(b"UNFK\x01");
        output.extend_from_slice(&protected);
        Ok(output)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = key;
        Err(unsupported())
    }
}

/// Unwraps only this API's bounded, versioned key blob with the same trusted binding.
/// DPAPI may return corrupted output for some tampering; structure/binding checks are additional
/// checks, not a separate cryptographic integrity guarantee. Authenticate an existing sealed
/// policy with this key before trusting recovery. This is not an anti-rollback anchor.
/// Zeroizing clears this returned allocation on drop; caller copies and native OS copies differ.
/// Native account/profile work can block; no hard deadline or explicit password is supplied.
pub fn unprotectPolicyKey(blob: &[u8], trustedBinding: &[u8]) -> io::Result<Zeroizing<[u8; 32]>> {
    validateBinding(trustedBinding)?;
    if blob.len() < 6 || blob.len() > 65536 || &blob[..4] != b"UNFK" {
        return Err(invalidData());
    }
    if blob[4] != 1 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Unsupported protected policy key version",
        ));
    }
    #[cfg(target_os = "windows")]
    {
        let record = crate::platform::policyKey::unprotect(&blob[5..], &entropy(trustedBinding))?;
        decodeKey(&record, trustedBinding)
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err(unsupported())
    }
}

fn validateBinding(binding: &[u8]) -> io::Result<()> {
    if binding.is_empty() || binding.len() > 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Policy key binding must contain 1..=4096 bytes",
        ));
    }
    Ok(())
}
fn invalidData() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid protected policy key")
}
#[cfg(not(target_os = "windows"))]
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "Native policy key protection is not implemented on this platform",
    )
}

#[cfg(any(target_os = "windows", test))]
fn entropy(binding: &[u8]) -> Vec<u8> {
    let mut output = b"unifinet.policy.key.v1\0".to_vec();
    output.extend_from_slice(&(binding.len() as u16).to_be_bytes());
    output.extend_from_slice(binding);
    output
}
#[cfg(any(target_os = "windows", test))]
fn encodeKey(key: &[u8; 32], binding: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut output = Zeroizing::new(entropy(binding));
    output.extend_from_slice(key);
    output
}
#[cfg(any(target_os = "windows", test))]
fn decodeKey(record: &[u8], binding: &[u8]) -> io::Result<Zeroizing<[u8; 32]>> {
    let prefix = entropy(binding);
    if record.len() != prefix.len() + 32 || !record.starts_with(&prefix) {
        return Err(invalidData());
    }
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(&record[prefix.len()..]);
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dedicatedRecordChecksExactDomainBindingAndLength() {
        let record = encodeKey(&[19; 32], b"profile");
        assert_eq!(*decodeKey(&record, b"profile").unwrap(), [19; 32]);
        assert!(decodeKey(&record, b"other").is_err());
        for length in 0..record.len() {
            assert!(decodeKey(&record[..length], b"profile").is_err());
        }
        let mut changed = record.to_vec();
        changed[0] ^= 1;
        assert!(decodeKey(&changed, b"profile").is_err());
        let mut changed = record.to_vec();
        changed.push(0);
        assert!(decodeKey(&changed, b"profile").is_err());
        let long = encodeKey(&[19; 32], &[1; 4096]);
        assert_eq!(*decodeKey(&long, &[1; 4096]).unwrap(), [19; 32]);
    }
}
