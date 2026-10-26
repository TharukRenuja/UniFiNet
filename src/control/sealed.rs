//! Authenticated policy envelopes; no key storage, filesystem, rollback anchor or native action.
#![allow(non_snake_case)]
use super::flowPolicyUpdate;
use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, Generate, KeyInit, Nonce, Payload},
};
use std::io;
use zeroize::Zeroizing;
fn associated(header: &[u8], binding: &[u8]) -> io::Result<Vec<u8>> {
    if !(1..=4096).contains(&binding.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Policy authority binding must contain1..4096 bytes",
        ));
    }
    let mut aad = b"unifinet.policy.seal.v1\0".to_vec();
    aad.extend_from_slice(header);
    aad.extend_from_slice(&(binding.len() as u32).to_be_bytes());
    aad.extend_from_slice(binding);
    Ok(aad)
}
fn authenticationError() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Policy record authentication failed",
    )
}
impl flowPolicyUpdate {
    /// AES-256-GCM with a fresh OS-random96-bit nonce. Key must be uniformly random secret
    /// material, not a password. Host owns key protection/rotation and authority binding.
    /// No caller-provided nonce, filesystem I/O or automatic publication. At most5681 bytes.
    pub fn seal(&self, key: &[u8; 32], binding: &[u8]) -> io::Result<Vec<u8>> {
        // Validate binding before obtaining randomness or encoding sensitive rules.
        associated(&[], binding)?;
        let plaintext = Zeroizing::new(self.encode()?);
        let nonce: Nonce<Aes256Gcm> =
            Nonce::<Aes256Gcm>::try_generate().map_err(io::Error::other)?;
        let mut output = b"UNFS\x01".to_vec();
        output.extend_from_slice(&nonce);
        let aad = associated(&output, binding)?;
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| authenticationError())?;
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| authenticationError())?;
        output.extend_from_slice(&ciphertext);
        Ok(output)
    }
    /// Authenticate/decrypt a bounded update. Wrong keys, bindings or modified bytes fail.
    /// Valid old ciphertext can still replay: compare against a trusted durable revision anchor
    /// before applying. Caller keys and decoded live policy remain the caller's responsibility.
    pub fn openSealed(bytes: &[u8], key: &[u8; 32], binding: &[u8]) -> io::Result<Self> {
        associated(&[], binding)?;
        if !(49..=5681).contains(&bytes.len()) || &bytes[..4] != b"UNFS" {
            return Err(authenticationError());
        }
        if bytes[4] != 1 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Unsupported sealed policy version",
            ));
        }
        let aad = associated(&bytes[..17], binding)?;
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| authenticationError())?;
        let nonce =
            Nonce::<Aes256Gcm>::try_from(&bytes[5..17]).map_err(|_| authenticationError())?;
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: &bytes[17..],
                        aad: &aad,
                    },
                )
                .map_err(|_| authenticationError())?,
        );
        Self::decode(&plaintext)
    }
}
