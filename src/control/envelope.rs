//! Private bounded authenticated envelopes; wrappers fix the record domain and byte limits.
#![allow(non_snake_case)]
use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, Generate, KeyInit, Nonce, Payload},
};
use std::{io, ops::RangeInclusive};
use zeroize::Zeroizing;

pub(super) fn validateBinding(binding: &[u8]) -> io::Result<()> {
    if !(1..=4096).contains(&binding.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Record authority binding must contain1..4096 bytes",
        ));
    }
    Ok(())
}
fn associated(header: &[u8], binding: &[u8], domain: &[u8]) -> Vec<u8> {
    let mut aad = domain.to_vec();
    aad.extend_from_slice(header);
    aad.extend_from_slice(&(binding.len() as u32).to_be_bytes());
    aad.extend_from_slice(binding);
    aad
}
fn authenticationError() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Record authentication failed")
}
pub(super) fn seal(
    plaintext: &[u8],
    key: &[u8; 32],
    binding: &[u8],
    magic: &[u8; 4],
    domain: &[u8],
    bounds: RangeInclusive<usize>,
) -> io::Result<Vec<u8>> {
    validateBinding(binding)?;
    if !bounds.contains(&plaintext.len()) {
        return Err(authenticationError());
    }
    let nonce: Nonce<Aes256Gcm> = Nonce::<Aes256Gcm>::try_generate().map_err(io::Error::other)?;
    let mut output = magic.to_vec();
    output.push(1);
    output.extend_from_slice(&nonce);
    let aad = associated(&output, binding, domain);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| authenticationError())?;
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| authenticationError())?;
    output.extend_from_slice(&ciphertext);
    Ok(output)
}
pub(super) fn open(
    bytes: &[u8],
    key: &[u8; 32],
    binding: &[u8],
    magic: &[u8; 4],
    domain: &[u8],
    bounds: RangeInclusive<usize>,
) -> io::Result<Zeroizing<Vec<u8>>> {
    validateBinding(binding)?;
    if !((bounds.start() + 33)..=(bounds.end() + 33)).contains(&bytes.len()) || &bytes[..4] != magic
    {
        return Err(authenticationError());
    }
    if bytes[4] != 1 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Unsupported sealed record version",
        ));
    }
    let aad = associated(&bytes[..17], binding, domain);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| authenticationError())?;
    let nonce = Nonce::<Aes256Gcm>::try_from(&bytes[5..17]).map_err(|_| authenticationError())?;
    Ok(Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &bytes[17..],
                    aad: &aad,
                },
            )
            .map_err(|_| authenticationError())?,
    ))
}
