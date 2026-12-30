use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::backends::BackendKind;
use crate::catalog::RiskLevel;
use crate::policy::PolicyConfig;
use crate::transaction::ProfileSettings;

/// Currently supported profile TOML schema version.
pub const PROFILE_SCHEMA_VERSION: u32 = 1;

/// Default directory for packaged (read-only) system profiles.
pub const SYSTEM_PROFILES_DIR: &str = "/usr/share/rigprofiled/profiles";

/// Default directory for administrator/user-defined profiles.
pub const USER_PROFILES_DIR: &str = "/etc/rigprofiled/profiles";

/// Declarative system tuning profile loaded from TOML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    /// Schema version of the profile file.
    pub schema_version: u32,
    /// Unique profile identifier.
    pub name: String,
    /// Human-readable description of the profile's intent.
    #[serde(default)]
    pub description: String,
    /// Maximum allowed risk level for settings in this profile (`safe`, `tradeoff`, `expert`).
    #[serde(default = "default_max_risk")]
    pub max_risk: RiskLevel,
    /// Explicit opt-in allowing unsafe deny-list overrides (defaults to `false`).
    #[serde(default)]
    pub allow_unsafe_overrides: bool,
    /// Desired settings grouped by backend (`[settings.sysctl]`, `[settings.sysfs]`, ...).
    #[serde(default)]
    pub settings: ProfileSettings,
}

const fn default_max_risk() -> RiskLevel {
    RiskLevel::Tradeoff
}

/// Errors returned when loading or serializing profiles.
#[derive(Debug, Error)]
pub enum ProfileError {
    /// A filesystem I/O operation failed.
    #[error("I/O error reading profile `{path}`: {source}")]
    Io {
        /// Path involved in the failed operation.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Parsing a profile TOML file failed.
    #[error("failed to parse TOML profile `{path}`: {source}")]
    ParseToml {
        /// Path to the profile file.
        path: String,
        /// Underlying TOML parse error.
        #[source]
        source: toml::de::Error,
    },

    /// Serializing a profile to TOML failed.
    #[error("failed to serialize TOML profile `{name}`: {source}")]
    SerializeToml {
        /// Profile name being serialized.
        name: String,
        /// Underlying TOML serialization error.
        #[source]
        source: toml::ser::Error,
    },

    /// The profile file specifies an unsupported `schema_version`.
    #[error("unsupported profile schema version {found} in `{path}` (expected {expected})")]
    UnsupportedSchema {
        /// Path to the profile file.
        path: String,
        /// Schema version found in the file.
        found: u32,
        /// Expected schema version.
        expected: u32,
    },

    /// The profile `name` field is empty or whitespace-only.
    #[error("profile name in `{path}` must not be empty")]
    EmptyName {
        /// Path to the invalid profile file.
        path: String,
    },
}

impl Profile {
    /// Loads and validates the header of a single TOML profile file.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError`] if reading, parsing, or header validation fails.
    pub fn load_from_path(path: &Path) -> Result<Self, ProfileError> {
        let content = fs::read_to_string(path).map_err(|source| ProfileError::Io {
            path: path.display().to_string(),
            source,
        })?;

        let profile: Self = toml::from_str(&content).map_err(|source| ProfileError::ParseToml {
            path: path.display().to_string(),
            source,
        })?;

        if profile.schema_version != PROFILE_SCHEMA_VERSION {
            return Err(ProfileError::UnsupportedSchema {
                path: path.display().to_string(),
                found: profile.schema_version,
                expected: PROFILE_SCHEMA_VERSION,
            });
        }

        if profile.name.trim().is_empty() {
            return Err(ProfileError::EmptyName {
                path: path.display().to_string(),
            });
        }

        Ok(profile)
    }

    /// Serializes this profile back into a pretty-printed TOML string.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError::SerializeToml`] if TOML serialization fails.
    pub fn to_toml_string(&self) -> Result<String, ProfileError> {
        toml::to_string_pretty(self).map_err(|source| ProfileError::SerializeToml {
            name: self.name.clone(),
            source,
        })
    }

    /// Returns a [`PolicyConfig`] derived from this profile's metadata.
    #[must_use]
    pub const fn policy_config(&self) -> PolicyConfig {
        PolicyConfig {
            max_risk: self.max_risk,
            allow_unsafe_overrides: self.allow_unsafe_overrides,
        }
    }

    /// Returns the settings map for `backend`, if defined in this profile.
    #[must_use]
    pub fn settings_for(&self, backend: BackendKind) -> Option<&BTreeMap<String, String>> {
        self.settings.get(&backend)
    }
}

/// Loads all profiles from `system_dir` and `user_dir`, merging them by name.
///
/// Profiles in `user_dir` override profiles in `system_dir` with the same `name`.
///
/// # Errors
///
/// Returns [`ProfileError`] if reading either directory or parsing any profile fails.
pub fn load_profiles_merged(
    system_dir: &Path,
    user_dir: &Path,
) -> Result<BTreeMap<String, Profile>, ProfileError> {
    let mut profiles = BTreeMap::new();

    for dir in [system_dir, user_dir] {
        if !dir.is_dir() {
            continue;
        }
        let read_dir = fs::read_dir(dir).map_err(|source| ProfileError::Io {
            path: dir.display().to_string(),
            source,
        })?;

        let mut paths: Vec<_> = read_dir
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("toml"))
            .collect();
        paths.sort();

        for path in paths {
            let profile = Profile::load_from_path(&path)?;
            profiles.insert(profile.name.clone(), profile);
        }
    }

    Ok(profiles)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_profile_toml_maps_to_backend_settings_and_policy() {
        let raw = r#"
schema_version = 1
name = "gaming-balanced"
description = "Balanced desktop gaming profile without weakening kernel security."
max_risk = "tradeoff"

[settings.sysctl]
"vm.max_map_count" = "1048576"
"kernel.split_lock_mitigate" = "0"

[settings.sysfs]
"transparent_hugepage.enabled" = "madvise"

[settings.limits]
"limits.nofile_hard" = "524288"
"#;

        let profile: Profile = toml::from_str(raw).unwrap();
        assert_eq!(profile.name, "gaming-balanced");
        assert_eq!(profile.policy_config().max_risk, RiskLevel::Tradeoff);
        assert!(!profile.policy_config().allow_unsafe_overrides);
        assert_eq!(
            profile
                .settings_for(BackendKind::Sysctl)
                .unwrap()
                .get("vm.max_map_count")
                .map(String::as_str),
            Some("1048576")
        );
        assert_eq!(
            profile
                .settings_for(BackendKind::Sysfs)
                .unwrap()
                .get("transparent_hugepage.enabled")
                .map(String::as_str),
            Some("madvise")
        );
    }
}
