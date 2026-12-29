use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::backends::{ApplyScope, BackendKind};

pub const SUPPORTED_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_VALUE: &str = "default";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Safe,
    Tradeoff,
    Expert,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueType {
    Int,
    Enum,
    String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogPreset {
    pub value: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEntry {
    pub key: String,
    pub category: String,
    pub label: String,
    pub path: Option<String>,
    #[serde(rename = "type")]
    pub value_type: ValueType,
    pub min: Option<i64>,
    pub max: Option<i64>,
    #[serde(default)]
    pub allowed_values: Vec<String>,
    pub scope: ApplyScope,
    pub risk: RiskLevel,
    pub description: String,
    #[serde(default)]
    pub presets: Vec<CatalogPreset>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackendCatalog {
    pub schema_version: u32,
    pub backend: BackendKind,
    #[serde(default)]
    pub entries: Vec<CatalogEntry>,
}

#[derive(Debug, Clone, Default)]
pub struct Catalog {
    by_backend: BTreeMap<BackendKind, BTreeMap<String, CatalogEntry>>,
}

#[derive(Debug, Error)]
pub enum CatalogError {
    #[error("I/O error reading catalog `{path}`: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse TOML catalog `{path}`: {source}")]
    ParseToml {
        path: String,
        #[source]
        source: toml::de::Error,
    },

    #[error("unsupported catalog schema version {found} in `{path}` (expected {expected})")]
    UnsupportedSchema {
        path: String,
        found: u32,
        expected: u32,
    },

    #[error("duplicate key `{key}` in catalog for backend `{backend}`")]
    DuplicateKey { backend: BackendKind, key: String },

    #[error("invalid catalog definition for `{key}`: {reason}")]
    InvalidDefinition { key: String, reason: String },

    #[error("unknown key `{key}` for backend `{backend}`")]
    UnknownKey { backend: BackendKind, key: String },

    #[error("invalid integer value `{value}` for key `{key}`")]
    InvalidInt { key: String, value: String },

    #[error("value {value} for key `{key}` is out of range [{min:?}, {max:?}]")]
    OutOfRange {
        key: String,
        value: i64,
        min: Option<i64>,
        max: Option<i64>,
    },

    #[error("value `{value}` for key `{key}` is not allowed (allowed: {allowed:?})")]
    ValueNotAllowed {
        key: String,
        value: String,
        allowed: Vec<String>,
    },

    #[error("value for key `{key}` cannot be empty or contain control characters")]
    InvalidString { key: String },
}

impl CatalogEntry {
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

    #[must_use]
    pub fn get(&self, backend: BackendKind, key: &str) -> Option<&CatalogEntry> {
        self.by_backend.get(&backend)?.get(key)
    }

    #[must_use]
    pub fn entries_for(&self, backend: BackendKind) -> Option<&BTreeMap<String, CatalogEntry>> {
        self.by_backend.get(&backend)
    }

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
