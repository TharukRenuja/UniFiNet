//! Explicit packet-only macOS preference changes; authorization belongs to the host.
#![allow(non_snake_case, non_camel_case_types)]
#[cfg(any(target_os = "macos", test))]
use std::io;
/// A host request, not an authorization token or provider acknowledgement.
#[non_exhaustive]
pub enum macosPacketChange {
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
        update: super::packetPolicy::packetQuotaUpdate,
    },
    remove {
        providerBundleIdentifier: String,
    },
}
#[cfg(any(target_os = "macos", test))]
impl macosPacketChange {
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
        super::filter::validateBundleIdentifier(self.provider())?;
        if let Self::configure { label, .. } = self {
            if label.len() > 512 || label.trim().is_empty() || label.chars().any(char::is_control) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Expected a bounded nonempty filter label without controls",
                ));
            }
        }
        if let Self::publishPolicy { update, .. } = self {
            if update.revision() == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Policy update revision must be nonzero",
                ));
            }
        }
        Ok(())
    }
    pub(crate) fn admits(
        &self,
        current: Option<&str>,
        hasConfiguration: bool,
        hasSocketFilter: bool,
    ) -> bool {
        if hasSocketFilter {
            return false;
        }
        if hasConfiguration {
            current == Some(self.provider())
        } else {
            matches!(self, Self::configure { .. })
        }
    }
}
#[cfg(target_os = "macos")]
pub use crate::platform::macos::preferences::{
    macosFilterPreferenceError, requestMacosPacketChange,
};
#[cfg(test)]
mod checks {
    use super::*;
    fn configure(name: &str, label: &str) -> macosPacketChange {
        macosPacketChange::configure {
            providerBundleIdentifier: name.into(),
            label: label.into(),
            enabled: false,
        }
    }
    #[test]
    fn requestValidationPrecedesNativeSubmission() {
        configure("org.example.packet", "Packet filter")
            .validate()
            .unwrap();
        for name in [
            "",
            ".org",
            "org.",
            "org..packet",
            "org/packet",
            "org.*",
            "org.é",
            "org. packet",
            "org\0packet",
        ] {
            assert!(configure(name, "Packet filter").validate().is_err());
        }
        assert!(
            configure(&"a".repeat(256), "Packet filter")
                .validate()
                .is_err()
        );
        for label in ["", "  ", "filter\nname", "filter\0name"] {
            assert!(configure("org.example.packet", label).validate().is_err());
        }
        assert!(
            configure("org.example.packet", &"a".repeat(513))
                .validate()
                .is_err()
        );
    }
    #[test]
    fn publicationRequiresAnExistingPacketOwner() {
        for update in [
            super::super::packetPolicy::packetQuotaUpdate::publish(1, &[]).unwrap(),
            super::super::packetPolicy::packetQuotaUpdate::revoke(2).unwrap(),
        ] {
            let request = macosPacketChange::publishPolicy {
                providerBundleIdentifier: "org.example.packet".into(),
                update,
            };
            request.validate().unwrap();
            assert!(!request.admits(None, false, false));
            assert!(request.admits(Some("org.example.packet"), true, false));
            assert!(!request.admits(Some("org.example.packet"), true, true));
        }
    }
    #[test]
    fn onlyExplicitPacketOwnerCanChangeExistingPreferences() {
        let request = configure("org.example.packet", "Packet filter");
        assert!(request.admits(None, false, false));
        assert!(request.admits(Some("org.example.packet"), true, false));
        for current in [None, Some("org.foreign.packet")] {
            assert!(!request.admits(current, true, false));
        }
        for request in [
            request,
            macosPacketChange::setEnabled {
                providerBundleIdentifier: "org.example.packet".into(),
                enabled: true,
            },
            macosPacketChange::remove {
                providerBundleIdentifier: "org.example.packet".into(),
            },
        ] {
            assert!(!request.admits(Some("org.example.packet"), true, true));
        }
        for request in [
            macosPacketChange::setEnabled {
                providerBundleIdentifier: "org.example.packet".into(),
                enabled: true,
            },
            macosPacketChange::remove {
                providerBundleIdentifier: "org.example.packet".into(),
            },
        ] {
            assert!(!request.admits(None, false, false));
            assert!(request.admits(Some("org.example.packet"), true, false));
        }
    }
}
