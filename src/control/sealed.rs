//! Authenticated policy envelopes; no key storage, filesystem, rollback anchor or native action.
#![allow(non_snake_case)]
use super::flowPolicyUpdate;
use crate::control::envelope;
use std::io;
use zeroize::Zeroizing;
impl flowPolicyUpdate {
    /// AES-256-GCM with a fresh OS-random96-bit nonce. Key must be uniformly random secret
    /// material, not a password. Host owns key protection/rotation and authority binding.
    /// No caller-provided nonce, filesystem I/O or automatic publication. At most5681 bytes.
    pub fn seal(&self, key: &[u8; 32], binding: &[u8]) -> io::Result<Vec<u8>> {
        envelope::validateBinding(binding)?;
        let plaintext = Zeroizing::new(self.encode()?);
        envelope::seal(
            &plaintext,
            key,
            binding,
            b"UNFS",
            b"unifinet.policy.seal.v1\0",
            16..=5648,
        )
    }
    /// Authenticate/decrypt a bounded update. Wrong keys, bindings or modified bytes fail.
    /// Valid old ciphertext can still replay: compare against a trusted durable revision anchor
    /// before applying. Caller keys and decoded live policy remain the caller's responsibility.
    pub fn openSealed(bytes: &[u8], key: &[u8; 32], binding: &[u8]) -> io::Result<Self> {
        let plaintext = envelope::open(
            bytes,
            key,
            binding,
            b"UNFS",
            b"unifinet.policy.seal.v1\0",
            16..=5648,
        )?;
        Self::decode(&plaintext)
    }
}
