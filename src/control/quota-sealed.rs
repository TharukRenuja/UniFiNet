//! Quota authentication does not establish continuity, revision authority or native enforcement.
#![allow(non_snake_case)]
use super::quotaCheckpoint;
use crate::control::envelope;
use std::io;
use zeroize::Zeroizing;
impl quotaCheckpoint {
    /// AES-256-GCM with a fresh OS-random96-bit nonce,53..=9269 bytes. Key must be uniformly
    /// random secret material, not a password. Host owns key custody/rotation and scope binding.
    /// No caller nonce, I/O, revision anchor or native quota installation is supplied.
    pub fn seal(&self, key: &[u8; 32], binding: &[u8]) -> io::Result<Vec<u8>> {
        envelope::validateBinding(binding)?;
        let plaintext = Zeroizing::new(self.encode());
        envelope::seal(
            &plaintext,
            key,
            binding,
            b"UNFZ",
            b"unifinet.quota.seal.v1\0",
            20..=9236,
        )
    }
    /// Authenticate/decrypt bounded quota evidence. Successful decryption does not prove
    /// freshness, continuity, source scope or measurement epoch. Independently verify the
    /// trusted revision and scope before use; native restoration remains a separate operation.
    /// Intermediate plaintext is zeroized; caller keys and the returned rows remain live.
    pub fn openSealed(bytes: &[u8], key: &[u8; 32], binding: &[u8]) -> io::Result<Self> {
        let plaintext = envelope::open(
            bytes,
            key,
            binding,
            b"UNFZ",
            b"unifinet.quota.seal.v1\0",
            20..=9236,
        )?;
        Self::decode(&plaintext)
    }
}
