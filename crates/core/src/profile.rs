use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::backends::BackendKind;
use crate::catalog::RiskLevel;
use crate::policy::PolicyConfig;
use crate::transaction::ProfileSettings;

/// Aktuálně podporovaná verze formátu profilů.
pub const PROFILE_SCHEMA_VERSION: u32 = 1;

/// Výchozí cesta k vestavěným (read-only) profilům balíčku.
pub const SYSTEM_PROFILES_DIR: &str = "/usr/share/rigprofiled/profiles";

/// Výchozí cesta k uživatelským profilům.
pub const USER_PROFILES_DIR: &str = "/etc/rigprofiled/profiles";

/// Deklarativní profil systému v TOML formátu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub schema_version: u32,
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Maximální povolená úroveň rizika pro tento profil (`safe`, `tradeoff`, `expert`).
    #[serde(default = "default_max_risk")]
    pub max_risk: RiskLevel,
    /// Explicitní opt-in pro override pravidel deny-listu (standardně `false`).
    #[serde(default)]
    pub allow_unsafe_overrides: bool,
    /// Nastavení seskupená podle backendu (`[settings.sysctl]`, `[settings.sysfs]`, ...).
    #[serde(default)]
    pub settings: ProfileSettings,
}

const fn default_max_risk() -> RiskLevel {
    RiskLevel::Tradeoff
}

/// Chyby při načítání nebo serializaci profilu.
#[derive(Debug, Error)]
pub enum ProfileError {
    #[error("I/O error reading profile `{path}`: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse TOML profile `{path}`: {source}")]
    ParseToml {
        path: String,
        #[source]
        source: toml::de::Error,
    },

    #[error("failed to serialize TOML profile `{name}`: {source}")]
    SerializeToml {
        name: String,
        #[source]
        source: toml::ser::Error,
    },

    #[error("unsupported profile schema version {found} in `{path}` (expected {expected})")]
    UnsupportedSchema {
        path: String,
        found: u32,
        expected: u32,
    },

    #[error("profile name in `{path}` must not be empty")]
    EmptyName { path: String },
}

impl Profile {
    /// Načte a zkontroluje hlavičku jednoho TOML profilu.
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

    /// Serializuje profil zpět do TOML (např. pro export nebo ukládání z budoucího GUI).
    pub fn to_toml_string(&self) -> Result<String, ProfileError> {
        toml::to_string_pretty(self).map_err(|source| ProfileError::SerializeToml {
            name: self.name.clone(),
            source,
        })
    }

    /// Vrátí `PolicyConfig` odvozený z metadat tohoto profilu.
    #[must_use]
    pub const fn policy_config(&self) -> PolicyConfig {
        PolicyConfig {
            max_risk: self.max_risk,
            allow_unsafe_overrides: self.allow_unsafe_overrides,
        }
    }

    /// Vrátí nastavení pro konkrétní backend, pokud je v profilu definováno.
    #[must_use]
    pub fn settings_for(&self, backend: BackendKind) -> Option<&BTreeMap<String, String>> {
        self.settings.get(&backend)
    }
}

/// Načte všechny profily ze systémového a uživatelského adresáře.
/// Uživatelské profily (`/etc/rigprofiled/profiles/`) přepisují vestavěné se stejným `name`.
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
