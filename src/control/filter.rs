//! Explicit macOS filter preference requests. Activation and authorization belong to the host.
#![allow(non_snake_case, non_camel_case_types)]
#[cfg(any(target_os = "macos", test))]
use std::io;
/// A trusted host request, not an approval or authorization token.
#[non_exhaustive]
pub enum macosFilterChange {
    configure {
        providerBundleIdentifier: String,
        label: String,
        enabled: bool,
    },
    setEnabled {
        providerBundleIdentifier: String,
        enabled: bool,
    },
    publishPolicy {
        providerBundleIdentifier: String,
        update: super::flows::macosFilterPolicyUpdate,
    },
    remove {
        providerBundleIdentifier: String,
    },
}
#[cfg(any(target_os = "macos", test))]
impl macosFilterChange {
    pub(crate) fn provider(&self) -> &str {
        match self {
            Self::configure {
                providerBundleIdentifier,
                ..
            }
            | Self::setEnabled {
                providerBundleIdentifier,
                ..
            }
            | Self::publishPolicy {
                providerBundleIdentifier,
                ..
            }
            | Self::remove {
                providerBundleIdentifier,
            } => providerBundleIdentifier,
        }
    }
    pub(crate) fn validate(&self) -> io::Result<()> {
        let name = self.provider();
        validateBundleIdentifier(name)?;
        if let Self::publishPolicy { update, .. } = self {
            if update.revision() == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Policy update revision must be nonzero",
                ));
            }
        }
        if let Self::configure { label, .. } = self {
            if label.len() > 512 || label.trim().is_empty() || label.chars().any(char::is_control) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Expected a bounded nonempty filter label without controls",
                ));
            }
        }
        Ok(())
    }
    pub(crate) fn admits(
        &self,
        current: Option<&str>,
        hasConfiguration: bool,
        hasPacketFilter: bool,
    ) -> bool {
        if hasPacketFilter {
            return false;
        }
        if hasConfiguration {
            current == Some(self.provider())
        } else {
            matches!(self, Self::configure { .. })
        }
    }
}
#[cfg(any(target_os = "macos", test))]
pub(crate) fn validateBundleIdentifier(name: &str) -> io::Result<()> {
    if name.is_empty()
        || name.len() > 255
        || name.split('.').any(str::is_empty)
        || !name
            .bytes()
            .all(|value| value.is_ascii_alphanumeric() || value == b'.' || value == b'-')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected a bounded explicit provider bundle identifier",
        ));
    }
    Ok(())
}
/// System-extension bundle lifecycle, separate from filter preference enablement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum macosExtensionOperation {
    activate,
    deactivate,
}
/// Explicit host decision for an offered same-team/bundle version conflict.
/// Allow can replace with an older version; this does not enforce a version ordering policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum macosExtensionReplacement {
    deny,
    allow,
}
#[cfg(target_os = "macos")]
pub use crate::platform::macos::extensions::{
    macosExtensionRequest, macosExtensionStatus, requestMacosExtension,
};
#[cfg(target_os = "macos")]
pub use crate::platform::macos::preferences::{
    macosFilterPreferenceError, requestMacosFilterChange,
};
#[cfg(test)]
mod checks {
    use super::*;
    fn change(name: &str) -> macosFilterChange {
        macosFilterChange::configure {
            providerBundleIdentifier: name.into(),
            label: "Network filter".into(),
            enabled: false,
        }
    }
    #[test]
    fn invalidRequestsNeverReachNativePreferences() {
        change("org.example.filter").validate().unwrap();
        for value in [
            "",
            ".org",
            "org.",
            "org..filter",
            "org/filter",
            "org\0filter",
            "org.*",
            "org.é",
            "org. filter",
        ] {
            assert!(change(value).validate().is_err());
        }
        assert!(change(&"a".repeat(256)).validate().is_err());
        for label in ["", "  ", "filter\nname", "filter\0name"] {
            let request = macosFilterChange::configure {
                providerBundleIdentifier: "org.example.filter".into(),
                label: label.into(),
                enabled: true,
            };
            assert!(request.validate().is_err());
        }
    }
    #[test]
    fn policyPublicationNeedsAnExistingOwnerAndNonzeroRevision() {
        let request = macosFilterChange::publishPolicy {
            providerBundleIdentifier: "org.example.filter".into(),
            update: super::super::flows::macosFilterPolicyUpdate::revoke { revision: 1 },
        };
        request.validate().unwrap();
        assert!(!request.admits(None, false, false));
        assert!(request.admits(Some("org.example.filter"), true, false));
        assert!(!request.admits(Some("org.example.filter"), true, true));
        let zero = macosFilterChange::publishPolicy {
            providerBundleIdentifier: "org.example.filter".into(),
            update: super::super::flows::macosFilterPolicyUpdate::revoke { revision: 0 },
        };
        assert!(zero.validate().is_err());
    }
    #[test]
    fn explicitOwnerAndSocketOnlyScopeAreRequired() {
        let request = change("org.example.filter");
        assert!(request.admits(None, false, false));
        assert!(request.admits(Some("org.example.filter"), true, false));
        for current in [None, Some("org.foreign.filter")] {
            assert!(!request.admits(current, true, false));
        }
        assert!(!request.admits(Some("org.example.filter"), true, true));
        for request in [
            macosFilterChange::setEnabled {
                providerBundleIdentifier: "org.example.filter".into(),
                enabled: false,
            },
            macosFilterChange::remove {
                providerBundleIdentifier: "org.example.filter".into(),
            },
        ] {
            assert!(!request.admits(None, false, false));
            assert!(request.admits(Some("org.example.filter"), true, false));
            assert!(!request.admits(Some("org.example.filter"), true, true));
        }
    }
}
