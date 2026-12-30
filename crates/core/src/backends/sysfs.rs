use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::backends::{
    ApplyReport, ApplyScope, Backend, BackendBaseline, BackendCapabilities, BackendError,
    BackendKind, BackendPlan, BaselineEntry, ChangeAction, DefaultSource, SettingDiff,
};
use crate::catalog::{Catalog, DEFAULT_VALUE, is_valid_sysfs_path};
use crate::fs_util::write_atomic_in_dir;

/// Drop-in filename owned by `rigprofiled`.
pub const DROPIN_FILENAME: &str = "90-rigprofiled.conf";

/// Default path to the managed `tmpfiles.d` drop-in file.
pub const DEFAULT_DROPIN_PATH: &str = "/etc/tmpfiles.d/90-rigprofiled.conf";

/// Default path to the `systemd-tmpfiles` binary.
pub const DEFAULT_SYSTEMD_TMPFILES_BIN: &str = "/usr/bin/systemd-tmpfiles";

/// Configurable filesystem paths and binary for [`SysfsBackend`].
#[derive(Debug, Clone)]
pub struct SysfsPaths {
    /// Root directory of the sysfs tree (`/sys`).
    pub sys_root: PathBuf,
    /// Path to the managed `90-rigprofiled.conf` drop-in file.
    pub dropin_path: PathBuf,
    /// Directories searched in `systemd-tmpfiles` priority order (later overrides earlier).
    pub search_dirs: Vec<(PathBuf, DefaultSource)>,
    /// Path to the `systemd-tmpfiles` binary.
    pub systemd_tmpfiles_bin: PathBuf,
}

impl Default for SysfsPaths {
    fn default() -> Self {
        Self {
            sys_root: PathBuf::from("/sys"),
            dropin_path: PathBuf::from(DEFAULT_DROPIN_PATH),
            search_dirs: vec![
                (
                    PathBuf::from("/usr/lib/tmpfiles.d"),
                    DefaultSource::DistroDropIn,
                ),
                (
                    PathBuf::from("/run/tmpfiles.d"),
                    DefaultSource::SystemCustomDropIn,
                ),
                (
                    PathBuf::from("/etc/tmpfiles.d"),
                    DefaultSource::SystemCustomDropIn,
                ),
            ],
            systemd_tmpfiles_bin: PathBuf::from(DEFAULT_SYSTEMD_TMPFILES_BIN),
        }
    }
}

/// Backend for managing parameters under `/sys/` via `/etc/tmpfiles.d/90-rigprofiled.conf`.
#[derive(Debug, Clone)]
pub struct SysfsBackend {
    paths: SysfsPaths,
    /// Map of logical catalog key (e.g. `transparent_hugepage.enabled`) to its `/sys/` path.
    key_paths: BTreeMap<String, PathBuf>,
}

impl SysfsBackend {
    /// Creates a backend with `/sys/` path mappings extracted from `catalog`.
    #[must_use]
    pub fn from_catalog(catalog: &Catalog) -> Self {
        Self::from_catalog_with_paths(catalog, SysfsPaths::default())
    }

    /// Creates a backend from `catalog` using custom filesystem paths (useful for testing).
    #[must_use]
    pub fn from_catalog_with_paths(catalog: &Catalog, paths: SysfsPaths) -> Self {
        let mut key_paths = BTreeMap::new();
        if let Some(entries) = catalog.entries_for(BackendKind::Sysfs) {
            for (key, entry) in entries {
                if let Some(path) = &entry.path
                    && is_valid_sysfs_path(path)
                {
                    key_paths.insert(key.clone(), PathBuf::from(path));
                }
            }
        }
        Self { paths, key_paths }
    }

    fn resolve_sys_path(&self, canonical_path: &Path) -> PathBuf {
        if let Ok(rel) = canonical_path.strip_prefix("/sys") {
            self.paths.sys_root.join(rel)
        } else {
            canonical_path.to_path_buf()
        }
    }

    fn read_sysfs_value(path: &Path) -> Option<String> {
        let raw = fs::read_to_string(path).ok()?;
        parse_sysfs_value(&raw)
    }

    fn write_sysfs_value(path: &Path, value: &str) -> Result<(), BackendError> {
        validate_sysfs_value(&path.display().to_string(), value)?;
        let mut payload = value.to_string();
        payload.push('\n');
        fs::write(path, payload).map_err(|source| BackendError::Io {
            path: path.display().to_string(),
            source,
        })
    }

    /// Scans `tmpfiles.d/*.conf` (excluding our own `90-rigprofiled.conf`) and returns a `sysfs_path -> BaselineEntry` map.
    fn scan_tmpfiles_defaults(&self) -> BTreeMap<PathBuf, BaselineEntry> {
        let mut resolved = BTreeMap::new();
        let own_file_name = self.paths.dropin_path.file_name();

        for (dir, source_kind) in &self.paths.search_dirs {
            let Ok(read_dir) = fs::read_dir(dir) else {
                continue;
            };

            let mut files: Vec<PathBuf> = read_dir
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("conf"))
                .filter(|p| p.file_name() != own_file_name)
                .collect();
            files.sort();

            for file in files {
                let Ok(content) = fs::read_to_string(&file) else {
                    continue;
                };
                for (target_path, value) in parse_tmpfiles_writes(&content) {
                    resolved.insert(
                        PathBuf::from(target_path),
                        BaselineEntry {
                            value,
                            source: *source_kind,
                            origin_path: Some(file.display().to_string()),
                        },
                    );
                }
            }
        }

        resolved
    }

    fn read_existing_dropin_map(&self) -> BTreeMap<String, String> {
        let Ok(content) = fs::read_to_string(&self.paths.dropin_path) else {
            return BTreeMap::new();
        };
        parse_tmpfiles_writes(&content).into_iter().collect()
    }

    fn render_dropin(entries_by_path: &BTreeMap<String, String>) -> String {
        let mut out = String::from(
            "# Managed by rigprofiled. Do not edit manually.\n\
 # Keys set to distribution defaults are intentionally omitted.\n\n",
        );
        for (path, value) in entries_by_path {
            out.push_str("w ");
            out.push_str(path);
            out.push_str(" - - - - ");
            out.push_str(value);
            out.push('\n');
        }
        out
    }

    fn write_dropin_atomic(&self, content: &str) -> Result<(), BackendError> {
        let parent = self
            .paths
            .dropin_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| BackendError::Io {
                path: self.paths.dropin_path.display().to_string(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "drop-in path has no parent directory",
                ),
            })?;

        write_atomic_in_dir(parent, &self.paths.dropin_path, content.as_bytes(), 0o644).map_err(
            |(path, source)| BackendError::Io {
                path: path.display().to_string(),
                source,
            },
        )
    }

    fn remove_dropin_if_exists(&self) -> Result<(), BackendError> {
        match fs::remove_file(&self.paths.dropin_path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(BackendError::Io {
                path: self.paths.dropin_path.display().to_string(),
                source,
            }),
        }
    }

    fn apply_with_systemd_tmpfiles(&self) -> Result<(), BackendError> {
        let output = Command::new(&self.paths.systemd_tmpfiles_bin)
            .arg("--create")
            .arg(&self.paths.dropin_path)
            .output()
            .map_err(|source| BackendError::Io {
                path: self.paths.systemd_tmpfiles_bin.display().to_string(),
                source,
            })?;

        if !output.status.success() {
            return Err(BackendError::CommandFailed {
                command: format!(
                    "{} --create {}",
                    self.paths.systemd_tmpfiles_bin.display(),
                    self.paths.dropin_path.display()
                ),
                status: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }

        Ok(())
    }

    /// Finds the logical catalog key for a given `/sys/` path.
    fn key_for_path(&self, target: &Path) -> Option<&str> {
        self.key_paths
            .iter()
            .find(|(_, path)| path.as_path() == target)
            .map(|(key, _)| key.as_str())
    }
}

impl Backend for SysfsBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Sysfs
    }

    fn detect(&self) -> Result<BackendCapabilities, BackendError> {
        let available = self.paths.sys_root.is_dir()
            && self.paths.systemd_tmpfiles_bin.exists()
            && !self.key_paths.is_empty();
        Ok(BackendCapabilities {
            available,
            provider: if self.paths.systemd_tmpfiles_bin.exists() {
                Some("systemd-tmpfiles".to_string())
            } else {
                None
            },
            supported_features: self.key_paths.keys().cloned().collect(),
            warning: None,
        })
    }

    fn read_current(&self, keys: &[&str]) -> Result<BTreeMap<String, String>, BackendError> {
        let mut out = BTreeMap::new();
        for &key in keys {
            if let Some(path) = self.key_paths.get(key)
                && let Some(val) = Self::read_sysfs_value(&self.resolve_sys_path(path))
            {
                out.insert(key.to_string(), val);
            }
        }
        Ok(out)
    }

    fn read_defaults(
        &self,
        keys: &[&str],
    ) -> Result<BTreeMap<String, BaselineEntry>, BackendError> {
        let tmpfiles_defaults = self.scan_tmpfiles_defaults();
        let mut out = BTreeMap::new();

        for &key in keys {
            let Some(path) = self.key_paths.get(key) else {
                continue;
            };

            if let Some(entry) = tmpfiles_defaults.get(path) {
                out.insert(key.to_string(), entry.clone());
            } else if let Some(value) = Self::read_sysfs_value(&self.resolve_sys_path(path)) {
                out.insert(
                    key.to_string(),
                    BaselineEntry {
                        value,
                        source: DefaultSource::KernelBuiltin,
                        origin_path: None,
                    },
                );
            }
        }

        Ok(out)
    }

    fn plan(
        &self,
        desired: &BTreeMap<String, String>,
        baseline: &BackendBaseline,
    ) -> Result<BackendPlan, BackendError> {
        let mut diffs = Vec::new();

        for (key, desired_value) in desired {
            let baseline_val = baseline.entries.get(key).map(|e| e.value.clone());
            let Some(path) = self.key_paths.get(key) else {
                diffs.push(SettingDiff {
                    key: key.clone(),
                    scope: ApplyScope::RuntimeAndBoot,
                    action: ChangeAction::SkippedMissingKey,
                    current: None,
                    desired: Some(desired_value.clone()),
                    baseline: baseline_val,
                    reason: Some("sysfs key is not mapped to a path in catalog".to_string()),
                });
                continue;
            };

            let current = Self::read_sysfs_value(&self.resolve_sys_path(path));
            if current.is_none() {
                diffs.push(SettingDiff {
                    key: key.clone(),
                    scope: ApplyScope::RuntimeAndBoot,
                    action: ChangeAction::SkippedMissingKey,
                    current: None,
                    desired: Some(desired_value.clone()),
                    baseline: baseline_val,
                    reason: Some(format!("sysfs path `{}` does not exist", path.display())),
                });
                continue;
            }

            let cur_val = current.clone().unwrap_or_default();
            let (action, target_val) = if desired_value == DEFAULT_VALUE {
                if baseline_val.as_deref() == Some(cur_val.as_str()) {
                    (ChangeAction::Unchanged, baseline_val.clone())
                } else {
                    (ChangeAction::RestoreDefault, baseline_val.clone())
                }
            } else if cur_val == *desired_value {
                (ChangeAction::Unchanged, Some(desired_value.clone()))
            } else {
                (ChangeAction::Set, Some(desired_value.clone()))
            };

            diffs.push(SettingDiff {
                key: key.clone(),
                scope: ApplyScope::RuntimeAndBoot,
                action,
                current,
                desired: target_val,
                baseline: baseline_val,
                reason: None,
            });
        }

        Ok(BackendPlan {
            backend: BackendKind::Sysfs,
            diffs,
            requires_reboot: false,
            target_dropin: Some(self.paths.dropin_path.display().to_string()),
        })
    }

    fn apply(&self, plan: &BackendPlan) -> Result<ApplyReport, BackendError> {
        let mut dropin_map = self.read_existing_dropin_map();
        let mut applied_keys = Vec::new();
        let mut restored_keys = Vec::new();
        let mut skipped_keys = Vec::new();
        let mut restore_runtime: Vec<(PathBuf, String)> = Vec::new();

        for diff in &plan.diffs {
            let Some(path) = self.key_paths.get(&diff.key) else {
                skipped_keys.push(diff.key.clone());
                continue;
            };
            let path_str = path.display().to_string();

            match diff.action {
                ChangeAction::Set => {
                    if let Some(val) = &diff.desired {
                        validate_sysfs_value(&diff.key, val)?;
                        dropin_map.insert(path_str, val.clone());
                        applied_keys.push(diff.key.clone());
                    }
                }
                ChangeAction::RestoreDefault => {
                    dropin_map.remove(&path_str);
                    restored_keys.push(diff.key.clone());
                    if let Some(base_val) = &diff.baseline {
                        validate_sysfs_value(&diff.key, base_val)?;
                        restore_runtime.push((path.clone(), base_val.clone()));
                    }
                }
                ChangeAction::SkippedMissingKey
                | ChangeAction::SkippedUnsupported
                | ChangeAction::SkippedExternalConflict
                | ChangeAction::BlockedByPolicy => {
                    skipped_keys.push(diff.key.clone());
                }
                ChangeAction::Unchanged => {}
            }
        }

        if dropin_map.is_empty() {
            self.remove_dropin_if_exists()?;
        } else {
            let content = Self::render_dropin(&dropin_map);
            self.write_dropin_atomic(&content)?;
            if !applied_keys.is_empty() {
                self.apply_with_systemd_tmpfiles()?;
            }
        }

        for (path, base_val) in restore_runtime {
            let live_path = self.resolve_sys_path(&path);
            if live_path.exists() {
                Self::write_sysfs_value(&live_path, &base_val)?;
            }
        }

        Ok(ApplyReport {
            backend: Some(BackendKind::Sysfs),
            applied_keys,
            restored_keys,
            skipped_keys,
            warnings: Vec::new(),
            reboot_required: false,
        })
    }

    fn rollback(&self, baseline: &BackendBaseline) -> Result<ApplyReport, BackendError> {
        let existing_paths: Vec<PathBuf> = self
            .read_existing_dropin_map()
            .into_keys()
            .map(PathBuf::from)
            .collect();
        self.remove_dropin_if_exists()?;

        let mut restored_keys = Vec::new();
        let mut warnings = Vec::new();

        for path in existing_paths {
            let Some(key) = self.key_for_path(&path) else {
                warnings.push(format!(
                    "managed tmpfiles path `{}` is no longer in catalog; reboot required",
                    path.display()
                ));
                continue;
            };

            let Some(entry) = baseline.entries.get(key) else {
                warnings.push(format!(
                    "no baseline value stored for `{key}`; reboot required for default"
                ));
                continue;
            };

            let live_path = self.resolve_sys_path(&path);
            if live_path.exists() {
                Self::write_sysfs_value(&live_path, &entry.value)?;
                restored_keys.push(key.to_string());
            }
        }

        Ok(ApplyReport {
            backend: Some(BackendKind::Sysfs),
            applied_keys: Vec::new(),
            restored_keys,
            skipped_keys: Vec::new(),
            warnings,
            reboot_required: false,
        })
    }
}

fn validate_sysfs_value(label: &str, value: &str) -> Result<(), BackendError> {
    if value.is_empty() || value != value.trim() || value.chars().any(char::is_control) {
        return Err(BackendError::Parse {
            backend: BackendKind::Sysfs,
            message: format!("invalid sysfs value for `{label}`"),
        });
    }
    Ok(())
}

/// Normalizes the contents of a `/sys/` file; for THP enums like `always [madvise] never`, returns `madvise`.
fn parse_sysfs_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let (Some(start), Some(end)) = (trimmed.find('['), trimmed.find(']'))
        && start < end
    {
        let selected = trimmed[start + 1..end].trim();
        if !selected.is_empty() {
            return Some(selected.to_string());
        }
    }

    Some(trimmed.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// Extracts `w <path> - - - - <value>` lines from `tmpfiles.d/*.conf` files.
fn parse_tmpfiles_writes(content: &str) -> Vec<(String, String)> {
    let mut parsed = Vec::new();

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        // Formát: w <path> <mode> <user> <group> <age> <argument...>
        if parts.len() >= 7 && parts[0] == "w" {
            let path = parts[1].to_string();
            let value = parts[6..].join(" ");
            parsed.push((path, value));
        }
    }

    parsed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sysfs_value_extracts_bracketed_enum_and_scalar() {
        assert_eq!(
            parse_sysfs_value("always [madvise] never\n").as_deref(),
            Some("madvise")
        );
        assert_eq!(parse_sysfs_value("4096\n").as_deref(), Some("4096"));
        assert_eq!(parse_sysfs_value(" \n"), None);
    }

    #[test]
    fn parse_tmpfiles_writes_handles_comments_and_ignores_other_types() {
        let input = r"
 # komentář
 d /run/something 0755 root root - -
 w /sys/kernel/mm/transparent_hugepage/enabled - - - - madvise
 w /sys/kernel/mm/transparent_hugepage/defrag - - - - defer+madvise
 ";

        assert_eq!(
            parse_tmpfiles_writes(input),
            vec![
                (
                    "/sys/kernel/mm/transparent_hugepage/enabled".to_string(),
                    "madvise".to_string()
                ),
                (
                    "/sys/kernel/mm/transparent_hugepage/defrag".to_string(),
                    "defer+madvise".to_string()
                ),
            ]
        );
    }

    #[test]
    fn render_dropin_generates_valid_tmpfiles_w_lines() {
        let mut map = BTreeMap::new();
        map.insert(
            "/sys/kernel/mm/transparent_hugepage/enabled".to_string(),
            "madvise".to_string(),
        );

        let rendered = SysfsBackend::render_dropin(&map);
        assert!(
            rendered.contains("w /sys/kernel/mm/transparent_hugepage/enabled - - - - madvise\n")
        );
    }
}
