//! Explicit Secret Service custody; transport and provider storage policy remain visible.
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    io,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

/// Explicit opt-in to unencrypted secret transfer over the caller's trusted session bus.
/// D-Bus and OS buffers can retain plaintext; the library cannot zeroize those copies.
#[derive(Clone, Copy, Debug)]
pub enum secretTransport {
    plain,
}

pub struct secretCollection {
    #[cfg(target_os = "linux")]
    native: std::sync::Arc<crate::platform::linux::secret::nativeCollection>,
}
/// Live, nonserializable reference bound to this connection, session and unique service owner.
/// No named exclusivity, persistent lookup, deletion or ownership over other clients is implied.
pub struct secretItem {
    #[cfg(target_os = "linux")]
    native: crate::platform::linux::secret::nativeItem,
}
#[derive(Debug)]
pub struct secretCreateError {
    pub creationMayExist: bool,
}
impl std::fmt::Display for secretCreateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret creation failed; do not blindly retry")
    }
}
impl std::error::Error for secretCreateError {}

/// Opens an existing direct collection under the currently existing Secret Service owner.
/// Caller must trust the current session-bus address, its daemon and the same-user provider.
/// No activation, collection creation, unlock, Prompt or plaintext file fallback occurs.
/// Same-account or privileged malware is outside this trust boundary; encryption at rest is
/// the provider's policy, not established by this API. Timing begins when the future is polled.
/// All deadlines are cooperative; native connection/runtime work may return late.
pub async fn openSecretCollection(
    collectionPath: &str,
    transport: secretTransport,
    timeout: Duration,
) -> io::Result<secretCollection> {
    let deadline = deadline(timeout)?;
    validatePath(collectionPath)?;
    let _ = transport;
    #[cfg(target_os = "linux")]
    {
        Ok(secretCollection {
            native: crate::platform::linux::secret::open(collectionPath, deadline).await?,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = deadline;
        Err(unsupported())
    }
}
impl secretCollection {
    /// Creates a new item using replace=false; existing items are never deliberately replaced.
    /// Identical names/attributes can coexist: this is not exclusive named creation.
    /// Binding is public lookup metadata and must be a trusted non-secret profile identifier.
    /// Supply a dedicated uniformly random key. A timeout/invalid reply can follow persisted
    /// creation without a returned reference; inspect provider state before retrying.
    pub async fn createKey(
        &self,
        key: &[u8; 32],
        trustedBinding: &str,
        timeout: Duration,
    ) -> io::Result<secretItem> {
        let deadline = deadline(timeout)?;
        validateBinding(trustedBinding)?;
        #[cfg(target_os = "linux")]
        {
            Ok(secretItem {
                native: self.native.create(key, trustedBinding, deadline).await?,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (key, deadline);
            Err(unsupported())
        }
    }
}
impl secretItem {
    /// Reads only this reference after validating provider ownership, session and inner binding.
    /// Never unlocks a locked item. A changed service owner fails rather than reconnecting.
    /// Same-provider item contents can change; authenticate the recovered policy independently.
    /// Returned/owned plaintext buffers are zeroized on drop; bus/serialization copies are not.
    /// Authenticate a sealed policy with the returned key before trusting restored policy state.
    pub async fn readKey(&self, timeout: Duration) -> io::Result<Zeroizing<[u8; 32]>> {
        let deadline = deadline(timeout)?;
        #[cfg(target_os = "linux")]
        {
            self.native.read(deadline).await
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = deadline;
            Err(unsupported())
        }
    }
}
fn deadline(timeout: Duration) -> io::Result<Instant> {
    if timeout.is_zero() {
        return Err(invalid());
    }
    Instant::now().checked_add(timeout).ok_or_else(invalid)
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "Invalid secret custody request bounds",
    )
}
pub(crate) fn validateBinding(binding: &str) -> io::Result<()> {
    if binding.is_empty()
        || binding.len() > 128
        || !binding
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return Err(invalid());
    }
    Ok(())
}
fn validatePath(path: &str) -> io::Result<()> {
    if !path.starts_with("/org/freedesktop/secrets/collection/")
        || path.len() > 512
        || path.split('/').skip(1).any(|part| {
            part.is_empty()
                || part.len() > 128
                || !part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
    {
        return Err(invalid());
    }
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "Secret Service custody unavailable",
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn boundsExcludeAliasesEmptyPathsAndSecretMetadata() {
        validatePath("/org/freedesktop/secrets/collection/profile").unwrap();
        for path in [
            "/",
            "/org/freedesktop/secrets/aliases/default",
            "/org/freedesktop/secrets/collection/",
            "/org/freedesktop/secrets/collection/profile/../x",
        ] {
            assert!(validatePath(path).is_err());
        }
        for binding in ["", "private password", "profile\nother", "a/b"] {
            assert!(validateBinding(binding).is_err());
        }
        assert!(validateBinding(&"a".repeat(129)).is_err());
        validateBinding("profile-1.account").unwrap();
    }
}
