use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::backends::{
    ApplyReport, ApplyScope, Backend, BackendBaseline, BackendCapabilities, BackendError,
    BackendKind, BackendPlan, BaselineEntry, ChangeAction, DefaultSource, SettingDiff,
};
use crate::catalog::{DEFAULT_VALUE, is_valid_catalog_key};
use crate::fs_util::write_atomic_in_dir;

/// Drop-in filename owned by `rigprofiled`.
pub const DROPIN_FILENAME: &str = "90-rigprofiled.conf";

/// Default path to the managed `sysctl.d` drop-in file.
pub const DEFAULT_DROPIN_PATH: &str = "/etc/sysctl.d/90-rigprofiled.conf";

/// Default path to the `systemd-sysctl` binary.
pub const DEFAULT_SYSTEMD_SYSCTL_BIN: &str = "/usr/lib/systemd/systemd-sysctl";

/// Configurable filesystem paths and binary for [`SysctlBackend`].
#[derive(Debug, Clone)]
pub struct SysctlPaths {
    /// Root directory of the `procfs` sysctl tree (`/proc/sys`).
    pub proc_sys_root: PathBuf,
    /// Path to the managed `90-rigprofiled.conf` drop-in file.
    pub dropin_path: PathBuf,
    /// Directories searched in `systemd-sysctl` priority order (later overrides earlier).
    pub search_dirs: Vec<(PathBuf, DefaultSource)>,
    /// Path to the `systemd-sysctl` binary.
    pub systemd_sysctl_bin: PathBuf,
}

impl Default for SysctlPaths {
    fn default() -> Self {
        Self {
            proc_sys_root: PathBuf::from("/proc/sys"),
            dropin_path: PathBuf::from(DEFAULT_DROPIN_PATH),
            search_dirs: vec![
                (
                    PathBuf::from("/usr/lib/sysctl.d"),
                    DefaultSource::DistroDropIn,
                ),
                (
                    PathBuf::from("/run/sysctl.d"),
                    DefaultSource::SystemCustomDropIn,
                ),
                (
                    PathBuf::from("/etc/sysctl.d"),
                    DefaultSource::SystemCustomDropIn,
                ),
            ],
            systemd_sysctl_bin: PathBuf::from(DEFAULT_SYSTEMD_SYSCTL_BIN),
        }
    }
}

/// Backend for managing kernel parameters via `/etc/sysctl.d/90-rigprofiled.conf` and `systemd-sysctl`.
#[derive(Debug, Clone, Default)]
pub struct SysctlBackend {
    paths: SysctlPaths,
}

impl SysctlBackend {
    /// Creates a new backend using standard system paths.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new backend using custom paths (useful for testing).
    #[must_use]
    pub fn with_paths(paths: SysctlPaths) -> Self {
        Self { paths }
    }

    fn key_to_proc_path(&self, key: &str) -> Result<PathBuf, BackendError> {
        if !is_valid_catalog_key(key) {
            return Err(BackendError::Parse {
                backend: BackendKind::Sysctl,
                message: format!("invalid sysctl key `{key}`"),
            });
        }
        let mut path = self.paths.proc_sys_root.clone();
        for segment in key.split('.') {
            path.push(segment);
        }
        Ok(path)
    }

    fn read_proc_key(&self, key: &str) -> Option<String> {
        let path = self.key_to_proc_path(key).ok()?;
        let raw = fs::read_to_string(path).ok()?;
        let normalized = raw.split_whitespace().collect::<Vec<_>>().join(" ");
        if normalized.is_empty() {
            None
        } else {
            Some(normalized)
        }
    }

    fn write_proc_key(&self, key: &str, value: &str) -> Result<(), BackendError> {
        validate_sysctl_value(key, value)?;
        let path = self.key_to_proc_path(key)?;
        let mut payload = value.to_string();
        payload.push('\n');

        fs::write(&path, payload).map_err(|source| BackendError::Io {
            path: path.display().to_string(),
            source,
        })
    }

    fn scan_dropin_defaults(&self) -> BTreeMap<String, BaselineEntry> {
        let mut resolved: BTreeMap<String, BaselineEntry> = BTreeMap::new();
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
                for (key, value) in parse_sysctl_conf(&content) {
                    resolved.insert(
                        key,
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

    fn render_dropin(entries: &BTreeMap<String, String>) -> String {
        let mut out = String::from(
            "# Managed by rigprofiled. Do not edit manually.\n\
 # Keys set to distribution defaults are intentionally omitted.\n\n",
        );
        for (key, value) in entries {
            out.push('-');
            out.push_str(key);
            out.push_str(" = ");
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

    fn reload_with_systemd_sysctl(&self, keys: &[String]) -> Result<(), BackendError> {
        if keys.is_empty() {
            return Ok(());
        }

        let mut cmd = Command::new(&self.paths.systemd_sysctl_bin);
        for key in keys {
            cmd.arg(format!("--prefix={key}"));
        }

        let output = cmd.output().map_err(|source| BackendError::Io {
            path: self.paths.systemd_sysctl_bin.display().to_string(),
            source,
        })?;

        if !output.status.success() {
            return Err(BackendError::CommandFailed {
                command: format!(
                    "{} {}",
                    self.paths.systemd_sysctl_bin.display(),
                    keys.iter()
                        .map(|k| format!("--prefix={k}"))
                        .collect::<Vec<_>>()
                        .join(" ")
                ),
                status: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }

        Ok(())
    }

    fn read_existing_dropin_map(&self) -> BTreeMap<String, String> {
        let Ok(content) = fs::read_to_string(&self.paths.dropin_path) else {
            return BTreeMap::new();
        };
        parse_sysctl_conf(&content).into_iter().collect()
    }
}

impl Backend for SysctlBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Sysctl
    }

    fn detect(&self) -> Result<BackendCapabilities, BackendError> {
        let proc_ok = self.paths.proc_sys_root.is_dir();
        let bin_ok = self.paths.systemd_sysctl_bin.exists();
        let available = proc_ok && bin_ok;

        let warning = if available && Path::new("/var/lib/secure-profiled").exists() {
            Some("detected /var/lib/secure-profiled; verify sysctl drop-in precedence".to_string())
        } else {
            None
        };

        Ok(BackendCapabilities {
            available,
            provider: if bin_ok {
                Some("systemd-sysctl".to_string())
            } else {
                None
            },
            supported_features: Vec::new(),
            warning,
        })
    }

    fn read_current(&self, keys: &[&str]) -> Result<BTreeMap<String, String>, BackendError> {
        let mut out = BTreeMap::new();
        for &key in keys {
            if let Some(value) = self.read_proc_key(key) {
                out.insert(key.to_string(), value);
            }
        }
        Ok(out)
    }

    fn read_defaults(
        &self,
        keys: &[&str],
    ) -> Result<BTreeMap<String, BaselineEntry>, BackendError> {
        let dropin_defaults = self.scan_dropin_defaults();
        let mut out = BTreeMap::new();

        for &key in keys {
            if let Some(entry) = dropin_defaults.get(key) {
                out.insert(key.to_string(), entry.clone());
            } else if let Some(value) = self.read_proc_key(key) {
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
            let current = self.read_proc_key(key);
            let base_entry = baseline.entries.get(key);
            let baseline_val = base_entry.map(|e| e.value.clone());

            if current.is_none() {
                diffs.push(SettingDiff {
                    key: key.clone(),
                    scope: ApplyScope::RuntimeAndBoot,
                    action: ChangeAction::SkippedMissingKey,
                    current: None,
                    desired: Some(desired_value.clone()),
                    baseline: baseline_val,
                    reason: Some("sysctl key does not exist on this kernel".to_string()),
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
            backend: BackendKind::Sysctl,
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
        let mut restore_runtime: Vec<(String, String)> = Vec::new();

        for diff in &plan.diffs {
            match diff.action {
                ChangeAction::Set => {
                    if let Some(val) = &diff.desired {
                        let _ = self.key_to_proc_path(&diff.key)?;
                        validate_sysctl_value(&diff.key, val)?;
                        dropin_map.insert(diff.key.clone(), val.clone());
                        applied_keys.push(diff.key.clone());
                    }
                }
                ChangeAction::RestoreDefault => {
                    let _ = self.key_to_proc_path(&diff.key)?;
                    dropin_map.remove(&diff.key);
                    restored_keys.push(diff.key.clone());
                    if let Some(base_val) = &diff.baseline {
                        validate_sysctl_value(&diff.key, base_val)?;
                        restore_runtime.push((diff.key.clone(), base_val.clone()));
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
        }

        self.reload_with_systemd_sysctl(&applied_keys)?;

        for (key, base_val) in restore_runtime {
            if self.key_to_proc_path(&key)?.exists() {
                self.write_proc_key(&key, &base_val)?;
            }
        }

        Ok(ApplyReport {
            backend: Some(BackendKind::Sysctl),
            applied_keys,
            restored_keys,
            skipped_keys,
            warnings: Vec::new(),
            reboot_required: false,
        })
    }

    fn rollback(&self, baseline: &BackendBaseline) -> Result<ApplyReport, BackendError> {
        let existing_keys: Vec<String> = self.read_existing_dropin_map().into_keys().collect();
        self.remove_dropin_if_exists()?;

        let mut restored_keys = Vec::new();
        let mut warnings = Vec::new();

        for key in existing_keys {
            let Some(entry) = baseline.entries.get(&key) else {
                warnings.push(format!(
                    "no baseline value stored for `{key}`; reboot required for default"
                ));
                continue;
            };

            if self.key_to_proc_path(&key)?.exists() {
                self.write_proc_key(&key, &entry.value)?;
                restored_keys.push(key);
            }
        }

        Ok(ApplyReport {
            backend: Some(BackendKind::Sysctl),
            applied_keys: Vec::new(),
            restored_keys,
            skipped_keys: Vec::new(),
            warnings,
            reboot_required: false,
        })
    }
}

fn validate_sysctl_value(key: &str, value: &str) -> Result<(), BackendError> {
    if value.is_empty() || value != value.trim() || value.chars().any(char::is_control) {
        return Err(BackendError::Parse {
            backend: BackendKind::Sysctl,
            message: format!("invalid sysctl value for `{key}`"),
        });
    }
    Ok(())
}

fn parse_sysctl_conf(content: &str) -> Vec<(String, String)> {
    let mut parsed = Vec::new();

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((raw_key, raw_value)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim().trim_start_matches('-').trim();
        let value = raw_value.split_whitespace().collect::<Vec<_>>().join(" ");
        if !key.is_empty() && !value.is_empty() {
            parsed.push((key.to_string(), value));
        }
    }

    parsed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sysctl_conf_handles_comments_and_dash_prefix() {
        let input = r"
 # komentář
 ; jiný komentář
 vm.swappiness = 60
 -kernel.split_lock_mitigate = 0
 net.core.default_qdisc = fq
 ";

        let parsed = parse_sysctl_conf(input);
        assert_eq!(
            parsed,
            vec![
                ("vm.swappiness".to_string(), "60".to_string()),
                ("kernel.split_lock_mitigate".to_string(), "0".to_string()),
                ("net.core.default_qdisc".to_string(), "fq".to_string()),
            ]
        );
    }

    #[test]
    fn render_dropin_uses_dash_prefix_and_is_deterministic() {
        let mut map = BTreeMap::new();
        map.insert("vm.swappiness".to_string(), "150".to_string());
        map.insert("kernel.split_lock_mitigate".to_string(), "0".to_string());

        let rendered = SysctlBackend::render_dropin(&map);
        assert!(rendered.contains("-kernel.split_lock_mitigate = 0\n"));
        assert!(rendered.contains("-vm.swappiness = 150\n"));
    }

    #[test]
    fn rejects_path_traversal_sysctl_keys() {
        let backend = SysctlBackend::new();
        assert!(backend.key_to_proc_path("../etc/passwd").is_err());
        assert!(backend.key_to_proc_path("/etc/passwd").is_err());
        assert!(backend.key_to_proc_path("vm..swappiness").is_err());
        assert!(backend.key_to_proc_path("vm.swappiness").is_ok());
    }
}
