use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::backends::{BackendBaseline, BackendKind};

/// Default path to the persistent baseline snapshot file.
pub const DEFAULT_BASELINE_PATH: &str = "/var/lib/rigprofiled/baseline.json";
/// Supported JSON schema version for `baseline.json`.
pub const BASELINE_SCHEMA_VERSION: u32 = 1;
/// Path to the procfs file containing the running kernel release string.
pub const KERNEL_OSRELEASE_PATH: &str = "/proc/sys/kernel/osrelease";

/// Reads the running kernel release string from `/proc/sys/kernel/osrelease`.
#[must_use]
pub fn read_kernel_release() -> Option<String> {
    read_kernel_release_from(Path::new(KERNEL_OSRELEASE_PATH))
}

fn read_kernel_release_from(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Persistent store of captured pre-modification system defaults.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineStore {
    /// Schema version of the serialized baseline file.
    pub schema_version: u32,
    /// Per-backend snapshots of captured default values.
    #[serde(default)]
    pub backends: BTreeMap<BackendKind, BackendBaseline>,
}

impl Default for BaselineStore {
    fn default() -> Self {
        Self {
            schema_version: BASELINE_SCHEMA_VERSION,
            backends: BTreeMap::new(),
        }
    }
}

impl BaselineStore {
    /// Returns the baseline snapshot for `kind`, if present.
    #[must_use]
    pub fn get(&self, kind: BackendKind) -> Option<&BackendBaseline> {
        self.backends.get(&kind)
    }

    /// Returns a mutable reference to the baseline snapshot for `kind`, inserting an empty one if missing.
    pub fn entry_mut(&mut self, kind: BackendKind) -> &mut BackendBaseline {
        self.backends
            .entry(kind)
            .or_insert_with(|| BackendBaseline {
                backend: Some(kind),
                kernel_release: None,
                entries: BTreeMap::new(),
            })
    }

    /// Loads a baseline snapshot from `path`, returning an empty store if the file does not exist.
    ///
    /// # Errors
    ///
    /// Returns [`BaselineError`] if reading, parsing, or schema validation fails.
    pub fn load_or_default(path: &Path) -> Result<Self, BaselineError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        Self::load_from_path(path)
    }

    /// Loads and validates a baseline snapshot from `path`.
    ///
    /// # Errors
    ///
    /// Returns [`BaselineError`] if reading, parsing, or schema validation fails.
    pub fn load_from_path(path: &Path) -> Result<Self, BaselineError> {
        let content = fs::read_to_string(path).map_err(|source| BaselineError::Io {
            path: path.display().to_string(),
            source,
        })?;

        let store: Self =
            serde_json::from_str(&content).map_err(|source| BaselineError::ParseJson {
                path: path.display().to_string(),
                source,
            })?;

        if store.schema_version != BASELINE_SCHEMA_VERSION {
            return Err(BaselineError::UnsupportedSchema {
                path: path.display().to_string(),
                found: store.schema_version,
                expected: BASELINE_SCHEMA_VERSION,
            });
        }

        Ok(store)
    }

    /// Saves the baseline atomically via temporary file, `sync_all()`, `rename()`, and directory `fsync()`.
    ///
    /// # Errors
    ///
    /// Returns [`BaselineError`] if serialization, directory creation, or atomic write fails.
    pub fn save_atomic(&self, path: &Path) -> Result<(), BaselineError> {
        let mut payload =
            serde_json::to_vec_pretty(self).map_err(|source| BaselineError::SerializeJson {
                path: path.display().to_string(),
                source,
            })?;
        payload.push(b'\n');

        write_atomic(path, &payload)
    }
}

/// Errors returned when loading or saving `baseline.json`.
#[derive(Debug, Error)]
pub enum BaselineError {
    /// A filesystem I/O operation failed.
    #[error("I/O error on baseline `{path}`: {source}")]
    Io {
        /// Path involved in the failed operation.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Deserializing the baseline JSON file failed.
    #[error("failed to parse JSON baseline `{path}`: {source}")]
    ParseJson {
        /// Path to the baseline file.
        path: String,
        /// Underlying JSON parse error.
        #[source]
        source: serde_json::Error,
    },

    /// Serializing the baseline store to JSON failed.
    #[error("failed to serialize JSON baseline `{path}`: {source}")]
    SerializeJson {
        /// Target baseline file path.
        path: String,
        /// Underlying JSON serialization error.
        #[source]
        source: serde_json::Error,
    },

    /// The baseline file specifies an unsupported `schema_version`.
    #[error("unsupported baseline schema version {found} in `{path}` (expected {expected})")]
    UnsupportedSchema {
        /// Path to the baseline file.
        path: String,
        /// Schema version found in the file.
        found: u32,
        /// Expected schema version.
        expected: u32,
    },

    /// The target baseline path does not have a parent directory.
    #[error("baseline path `{path}` has no parent directory")]
    MissingParentDir {
        /// Invalid target path.
        path: String,
    },
}

fn write_atomic(target_path: &Path, data: &[u8]) -> Result<(), BaselineError> {
    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| BaselineError::MissingParentDir {
            path: target_path.display().to_string(),
        })?;

    fs::create_dir_all(parent).map_err(|source| BaselineError::Io {
        path: parent.display().to_string(),
        source,
    })?;

    let (tmp_path, mut tmp_file) = create_temp_file(parent, target_path)?;

    let write_result = (|| -> Result<(), std::io::Error> {
        tmp_file.write_all(data)?;
        tmp_file.sync_all()?;
        Ok(())
    })();

    if let Err(source) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(BaselineError::Io {
            path: tmp_path.display().to_string(),
            source,
        });
    }

    drop(tmp_file);

    if let Err(source) = fs::rename(&tmp_path, target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(BaselineError::Io {
            path: target_path.display().to_string(),
            source,
        });
    }

    sync_dir(parent)?;

    Ok(())
}

fn create_temp_file(parent: &Path, target_path: &Path) -> Result<(PathBuf, File), BaselineError> {
    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("baseline.json");
    let pid = std::process::id();

    for attempt in 0_u32..16 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{nanos}.{attempt}"));

        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&tmp_path)
        {
            Ok(file) => return Ok((tmp_path, file)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(source) => {
                return Err(BaselineError::Io {
                    path: tmp_path.display().to_string(),
                    source,
                });
            }
        }
    }

    Err(BaselineError::Io {
        path: parent.display().to_string(),
        source: std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique temporary file for atomic baseline write",
        ),
    })
}

fn sync_dir(dir: &Path) -> Result<(), BaselineError> {
    let dir_file = File::open(dir).map_err(|source| BaselineError::Io {
        path: dir.display().to_string(),
        source,
    })?;
    dir_file.sync_all().map_err(|source| BaselineError::Io {
        path: dir.display().to_string(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backends::{BaselineEntry, DefaultSource};

    fn test_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "rigprofiled-baseline-{name}-{}-{nanos}",
            std::process::id()
        ))
    }

    #[test]
    fn load_or_default_returns_empty_when_missing() {
        let dir = test_dir("missing");
        let path = dir.join("baseline.json");

        let store = BaselineStore::load_or_default(&path).unwrap();
        assert_eq!(store.schema_version, BASELINE_SCHEMA_VERSION);
        assert!(store.backends.is_empty());
    }

    #[test]
    fn save_atomic_round_trips_and_leaves_no_temp_files() {
        let dir = test_dir("roundtrip");
        let path = dir.join("baseline.json");

        let mut store = BaselineStore::default();
        let sysctl = store.entry_mut(BackendKind::Sysctl);
        sysctl.kernel_release = Some("6.12.0-test".to_string());
        sysctl.entries.insert(
            "vm.swappiness".to_string(),
            BaselineEntry {
                value: "60".to_string(),
                source: DefaultSource::KernelBuiltin,
                origin_path: None,
            },
        );

        store.save_atomic(&path).unwrap();

        let loaded = BaselineStore::load_from_path(&path).unwrap();
        assert_eq!(loaded.schema_version, BASELINE_SCHEMA_VERSION);
        let loaded_sysctl = loaded.get(BackendKind::Sysctl).unwrap();
        assert_eq!(loaded_sysctl.kernel_release.as_deref(), Some("6.12.0-test"));
        assert_eq!(loaded_sysctl.entries["vm.swappiness"].value, "60");

        let entries: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0], "baseline.json");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_rejects_unsupported_schema_version() {
        let dir = test_dir("schema");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("baseline.json");

        fs::write(&path, r#"{"schema_version": 99, "backends": {}}"#).unwrap();
        let err = BaselineStore::load_from_path(&path).unwrap_err();
        assert!(matches!(
            err,
            BaselineError::UnsupportedSchema { found: 99, .. }
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_kernel_release_trims_newline_and_rejects_empty() {
        let dir = test_dir("osrelease");
        fs::create_dir_all(&dir).unwrap();

        let valid = dir.join("osrelease");
        fs::write(&valid, "6.12.7-200.fc41.x86_64\n").unwrap();
        assert_eq!(
            read_kernel_release_from(&valid).as_deref(),
            Some("6.12.7-200.fc41.x86_64")
        );

        let empty = dir.join("empty");
        fs::write(&empty, " \n").unwrap();
        assert_eq!(read_kernel_release_from(&empty), None);

        let missing = dir.join("does-not-exist");
        assert_eq!(read_kernel_release_from(&missing), None);

        let _ = fs::remove_dir_all(&dir);
    }
}
