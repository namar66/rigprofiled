use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::backends::{ApplyScope, BackendKind};

/// Currently supported TOML catalog schema version.
pub const SUPPORTED_SCHEMA_VERSION: u32 = 1;
/// Special sentinel value requesting restoration of the distribution default.
pub const DEFAULT_VALUE: &str = "default";

/// Risk classification assigned to catalog entries and profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    /// Low-risk setting suitable for general desktop use.
    Safe,
    /// Setting with noticeable trade-offs (performance, security, or compatibility).
    Tradeoff,
    /// Advanced setting intended for experienced users.
    Expert,
}

/// Supported value types for catalog entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueType {
    /// Signed 64-bit integer with optional `min`/`max` bounds.
    Int,
    /// Value constrained to an explicit `allowed_values` list.
    Enum,
    /// Non-empty single-line string without control characters.
    String,
}

/// Named UI preset value for a catalog entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogPreset {
    /// Underlying parameter value.
    pub value: String,
    /// Human-readable label shown to users.
    pub label: String,
}

/// Metadata and validation rules for a single cataloged parameter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEntry {
    /// Logical parameter key (e.g. `vm.swappiness`).
    pub key: String,
    /// Logical grouping category for display.
    pub category: String,
    /// Short human-readable label.
    pub label: String,
    /// Optional absolute filesystem path (used by `sysfs` entries).
    pub path: Option<String>,
    /// Expected value type.
    #[serde(rename = "type")]
    pub value_type: ValueType,
    /// Optional inclusive minimum for [`ValueType::Int`].
    pub min: Option<i64>,
    /// Optional inclusive maximum for [`ValueType::Int`].
    pub max: Option<i64>,
    /// Allowed values for [`ValueType::Enum`].
    #[serde(default)]
    pub allowed_values: Vec<String>,
    /// Scope describing when changes take effect.
    pub scope: ApplyScope,
    /// Risk classification for the setting.
    pub risk: RiskLevel,
    /// Detailed description of the parameter's behavior.
    pub description: String,
    /// Optional named presets for UI tools.
    #[serde(default)]
    pub presets: Vec<CatalogPreset>,
}

/// Deserialized representation of a single backend TOML catalog file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackendCatalog {
    /// Schema version of the catalog file.
    pub schema_version: u32,
    /// Target backend for all entries in this file.
    pub backend: BackendKind,
    /// Catalog entries defined in this file.
    #[serde(default)]
    pub entries: Vec<CatalogEntry>,
}

/// In-memory collection of validated catalog entries grouped by backend.
#[derive(Debug, Clone, Default)]
pub struct Catalog {
    by_backend: BTreeMap<BackendKind, BTreeMap<String, CatalogEntry>>,
}

/// Errors returned when loading or validating parameter catalogs and values.
#[derive(Debug, Error)]
pub enum CatalogError {
    /// A filesystem I/O operation failed.
    #[error("I/O error reading catalog `{path}`: {source}")]
    Io {
        /// Path involved in the failed operation.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Parsing a TOML catalog file failed.
    #[error("failed to parse TOML catalog `{path}`: {source}")]
    ParseToml {
        /// Path to the TOML file.
        path: String,
        /// Underlying TOML parse error.
        #[source]
        source: toml::de::Error,
    },

    /// The catalog file specifies an unsupported `schema_version`.
    #[error("unsupported catalog schema version {found} in `{path}` (expected {expected})")]
    UnsupportedSchema {
        /// Path to the TOML file.
        path: String,
        /// Schema version found in the file.
        found: u32,
        /// Expected schema version.
        expected: u32,
    },

    /// A key was defined more than once for the same backend.
    #[error("duplicate key `{key}` in catalog for backend `{backend}`")]
    DuplicateKey {
        /// Backend containing the duplicate key.
        backend: BackendKind,
        /// Duplicate setting key.
        key: String,
    },

    /// A catalog entry definition violates structural invariants.
    #[error("invalid catalog definition for `{key}`: {reason}")]
    InvalidDefinition {
        /// Offending setting key.
        key: String,
        /// Explanation of why the definition is invalid.
        reason: String,
    },

    /// A setting key is not present in the catalog for the specified backend.
    #[error("unknown key `{key}` for backend `{backend}`")]
    UnknownKey {
        /// Target backend.
        backend: BackendKind,
        /// Unknown setting key.
        key: String,
    },

    /// An integer parameter could not be parsed as `i64`.
    #[error("invalid integer value `{value}` for key `{key}`")]
    InvalidInt {
        /// Setting key.
        key: String,
        /// Raw value that failed to parse.
        value: String,
    },

    /// An integer parameter value lies outside its configured bounds.
    #[error("value {value} for key `{key}` is out of range [{min:?}, {max:?}]")]
    OutOfRange {
        /// Setting key.
        key: String,
        /// Parsed integer value.
        value: i64,
        /// Inclusive minimum bound, if defined.
        min: Option<i64>,
        /// Inclusive maximum bound, if defined.
        max: Option<i64>,
    },

    /// An enum parameter value is not listed in `allowed_values`.
    #[error("value `{value}` for key `{key}` is not allowed (allowed: {allowed:?})")]
    ValueNotAllowed {
        /// Setting key.
        key: String,
        /// Rejected value.
        value: String,
        /// Allowed values defined by the catalog entry.
        allowed: Vec<String>,
    },

    /// A string parameter value is empty or contains control/newline characters.
    #[error("value for key `{key}` cannot be empty or contain control characters")]
    InvalidString {
        /// Setting key.
        key: String,
    },
}

impl CatalogEntry {
    /// Validates the structural definition of this catalog entry for `backend`.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidDefinition`] if required fields or bounds are invalid.
    pub fn validate_definition(&self, backend: BackendKind) -> Result<(), CatalogError> {
        if self.key.trim().is_empty() {
            return Err(CatalogError::InvalidDefinition {
                key: self.key.clone(),
                reason: "key must not be empty".to_string(),
            });
        }

        if backend == BackendKind::Sysfs && self.path.as_deref().unwrap_or("").is_empty() {
            return Err(CatalogError::InvalidDefinition {
                key: self.key.clone(),
                reason: "sysfs entry must define a non-empty `path`".to_string(),
            });
        }

        match self.value_type {
            ValueType::Int => {
                if let (Some(min), Some(max)) = (self.min, self.max)
                    && min > max
                {
                    return Err(CatalogError::InvalidDefinition {
                        key: self.key.clone(),
                        reason: format!("min ({min}) is greater than max ({max})"),
                    });
                }
            }
            ValueType::Enum => {
                if self.allowed_values.is_empty() {
                    return Err(CatalogError::InvalidDefinition {
                        key: self.key.clone(),
                        reason: "enum entry must define non-empty `allowed_values`".to_string(),
                    });
                }
            }
            ValueType::String => {}
        }

        for preset in &self.presets {
            self.validate_value(&preset.value)?;
        }

        Ok(())
    }

    /// Validates a raw parameter value against this entry's type and constraints.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] if `raw` does not match the entry's type or bounds.
    pub fn validate_value(&self, raw: &str) -> Result<(), CatalogError> {
        let value = raw.trim();

        if value == DEFAULT_VALUE {
            return Ok(());
        }

        if value.is_empty() || value.chars().any(char::is_control) {
            return Err(CatalogError::InvalidString {
                key: self.key.clone(),
            });
        }

        match self.value_type {
            ValueType::Int => {
                let parsed: i64 = value.parse().map_err(|_| CatalogError::InvalidInt {
                    key: self.key.clone(),
                    value: value.to_string(),
                })?;

                if let Some(min) = self.min
                    && parsed < min
                {
                    return Err(CatalogError::OutOfRange {
                        key: self.key.clone(),
                        value: parsed,
                        min: self.min,
                        max: self.max,
                    });
                }

                if let Some(max) = self.max
                    && parsed > max
                {
                    return Err(CatalogError::OutOfRange {
                        key: self.key.clone(),
                        value: parsed,
                        min: self.min,
                        max: self.max,
                    });
                }

                Ok(())
            }
            ValueType::Enum => {
                if self.allowed_values.iter().any(|v| v == value) {
                    Ok(())
                } else {
                    Err(CatalogError::ValueNotAllowed {
                        key: self.key.clone(),
                        value: value.to_string(),
                        allowed: self.allowed_values.clone(),
                    })
                }
            }
            ValueType::String => Ok(()),
        }
    }
}

impl BackendCatalog {
    /// Loads a single TOML backend catalog from `path`.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] if reading, parsing, or validating the file fails.
    pub fn load_from_path(path: &Path) -> Result<Self, CatalogError> {
        let content = fs::read_to_string(path).map_err(|source| CatalogError::Io {
            path: path.display().to_string(),
            source,
        })?;

        let catalog: Self = toml::from_str(&content).map_err(|source| CatalogError::ParseToml {
            path: path.display().to_string(),
            source,
        })?;

        if catalog.schema_version != SUPPORTED_SCHEMA_VERSION {
            return Err(CatalogError::UnsupportedSchema {
                path: path.display().to_string(),
                found: catalog.schema_version,
                expected: SUPPORTED_SCHEMA_VERSION,
            });
        }

        let mut seen = BTreeSet::new();
        for entry in &catalog.entries {
            if !seen.insert(entry.key.as_str()) {
                return Err(CatalogError::DuplicateKey {
                    backend: catalog.backend,
                    key: entry.key.clone(),
                });
            }
            entry.validate_definition(catalog.backend)?;
        }

        Ok(catalog)
    }
}

impl Catalog {
    /// Loads and merges all `.toml` catalog files from `dir`.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] if reading the directory or any catalog file fails.
    pub fn load_from_dir(dir: &Path) -> Result<Self, CatalogError> {
        let mut catalog = Self::default();
        let read_dir = fs::read_dir(dir).map_err(|source| CatalogError::Io {
            path: dir.display().to_string(),
            source,
        })?;

        for item in read_dir {
            let item = item.map_err(|source| CatalogError::Io {
                path: dir.display().to_string(),
                source,
            })?;
            let path = item.path();
            if path.extension().and_then(|e| e.to_str()) != Some("toml") {
                continue;
            }

            let backend_catalog = BackendCatalog::load_from_path(&path)?;
            catalog.insert_backend_catalog(backend_catalog)?;
        }

        Ok(catalog)
    }

    /// Validates and inserts all entries from `cat` into this catalog.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] if any definition is invalid or a key is duplicated.
    pub fn insert_backend_catalog(&mut self, cat: BackendCatalog) -> Result<(), CatalogError> {
        let map = self.by_backend.entry(cat.backend).or_default();
        for entry in cat.entries {
            if map.contains_key(&entry.key) {
                return Err(CatalogError::DuplicateKey {
                    backend: cat.backend,
                    key: entry.key,
                });
            }
            map.insert(entry.key.clone(), entry);
        }
        Ok(())
    }

    /// Returns the catalog entry for `(backend, key)`, if present.
    #[must_use]
    pub fn get(&self, backend: BackendKind, key: &str) -> Option<&CatalogEntry> {
        self.by_backend.get(&backend)?.get(key)
    }

    /// Returns all catalog entries registered for `backend`, if any.
    #[must_use]
    pub fn entries_for(&self, backend: BackendKind) -> Option<&BTreeMap<String, CatalogEntry>> {
        self.by_backend.get(&backend)
    }

    /// Looks up `(backend, key)` and validates `value` against its definition.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::UnknownKey`] if the key is missing or a value validation error otherwise.
    pub fn validate_setting(
        &self,
        backend: BackendKind,
        key: &str,
        value: &str,
    ) -> Result<&CatalogEntry, CatalogError> {
        let entry = self
            .get(backend, key)
            .ok_or_else(|| CatalogError::UnknownKey {
                backend,
                key: key.to_string(),
            })?;
        entry.validate_value(value)?;
        Ok(entry)
    }
}
