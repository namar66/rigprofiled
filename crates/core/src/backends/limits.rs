use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use crate::backends::{
    ApplyReport, ApplyScope, Backend, BackendBaseline, BackendCapabilities, BackendError,
    BackendKind, BackendPlan, BaselineEntry, ChangeAction, DefaultSource, SettingDiff,
};
use crate::catalog::DEFAULT_VALUE;

/// Drop-in filename owned by `rigprofiled`.
pub const DROPIN_FILENAME: &str = "90-rigprofiled.conf";

/// Default path to the managed `limits.d` drop-in file.
pub const DEFAULT_DROPIN_PATH: &str = "/etc/security/limits.d/90-rigprofiled.conf";

/// Default target domain for user limits (standard desktop administrator group).
pub const DEFAULT_TARGET_DOMAIN: &str = "@wheel";

/// Configurable filesystem paths and target domain for [`LimitsBackend`].
#[derive(Debug, Clone)]
pub struct LimitsPaths {
    /// Path to the managed `90-rigprofiled.conf` drop-in file.
    pub dropin_path: PathBuf,
    /// Directory containing `limits.d` configuration files.
    pub limits_d_dir: PathBuf,
    /// Domain column written into `limits.conf` entries (e.g. `@wheel`).
    pub target_domain: String,
}

impl Default for LimitsPaths {
    fn default() -> Self {
        Self {
            dropin_path: PathBuf::from(DEFAULT_DROPIN_PATH),
            limits_d_dir: PathBuf::from("/etc/security/limits.d"),
            target_domain: DEFAULT_TARGET_DOMAIN.to_string(),
        }
    }
}

/// Maps a logical key from `limits.toml` to a `(type, item)` pair for `limits.conf`.
fn map_limit_key(key: &str) -> Option<(&'static str, &'static str)> {
    match key {
        "limits.nofile_soft" => Some(("soft", "nofile")),
        "limits.nofile_hard" => Some(("hard", "nofile")),
        "limits.memlock" => Some(("-", "memlock")),
        "limits.nice" => Some(("-", "nice")),
        "limits.rtprio" => Some(("-", "rtprio")),
        _ => None,
    }
}

/// Reverse-maps a `(type, item)` pair back to a logical catalog key.
fn reverse_map_limit(limit_type: &str, item: &str) -> Option<&'static str> {
    match (limit_type, item) {
        ("soft", "nofile") => Some("limits.nofile_soft"),
        ("hard", "nofile") => Some("limits.nofile_hard"),
        ("-" | "soft" | "hard", "memlock") => Some("limits.memlock"),
        ("-" | "soft" | "hard", "nice") => Some("limits.nice"),
        ("-" | "soft" | "hard", "rtprio") => Some("limits.rtprio"),
        _ => None,
    }
}

/// Backend for managing `pam_limits` resource limits via a `limits.d` drop-in.
#[derive(Debug, Clone, Default)]
pub struct LimitsBackend {
    paths: LimitsPaths,
}

impl LimitsBackend {
    /// Creates a new backend using standard system paths.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new backend using custom paths (useful for testing).
    #[must_use]
    pub fn with_paths(paths: LimitsPaths) -> Self {
        Self { paths }
    }

    fn read_existing_dropin_map(&self) -> BTreeMap<String, String> {
        let Ok(content) = fs::read_to_string(&self.paths.dropin_path) else {
            return BTreeMap::new();
        };
        parse_limits_conf(&content)
            .into_iter()
            .filter_map(|line| {
                let key = reverse_map_limit(&line.limit_type, &line.item)?;
                Some((key.to_string(), line.value))
            })
            .collect()
    }

    fn scan_other_defaults(&self) -> BTreeMap<String, BaselineEntry> {
        let mut resolved = BTreeMap::new();
        let own_name = self.paths.dropin_path.file_name();

        let Ok(read_dir) = fs::read_dir(&self.paths.limits_d_dir) else {
            return resolved;
        };

        let mut files: Vec<PathBuf> = read_dir
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("conf"))
            .filter(|p| p.file_name() != own_name)
            .collect();
        files.sort();

        for file in files {
            let Ok(content) = fs::read_to_string(&file) else {
                continue;
            };
            for line in parse_limits_conf(&content) {
                if line.domain != self.paths.target_domain && line.domain != "*" {
                    continue;
                }
                if let Some(key) = reverse_map_limit(&line.limit_type, &line.item) {
                    resolved.insert(
                        key.to_string(),
                        BaselineEntry {
                            value: line.value,
                            source: DefaultSource::SystemCustomDropIn,
                            origin_path: Some(file.display().to_string()),
                        },
                    );
                }
            }
        }

        resolved
    }

    fn render_dropin(&self, entries: &BTreeMap<String, String>) -> String {
        let mut out = String::from(
            "# Managed by rigprofiled. Do not edit manually.\n\
 # Changes apply to newly started sessions (pam_limits).\n\n",
        );
        for (key, value) in entries {
            if let Some((limit_type, item)) = map_limit_key(key) {
                let _ = writeln!(
                    out,
                    "{} {} {} {}",
                    self.paths.target_domain, limit_type, item, value
                );
            }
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

        fs::create_dir_all(parent).map_err(|source| BackendError::Io {
            path: parent.display().to_string(),
            source,
        })?;

        let tmp_path = parent.join(format!(".{DROPIN_FILENAME}.tmp.{}", std::process::id()));
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(&tmp_path)
            .map_err(|source| BackendError::Io {
                path: tmp_path.display().to_string(),
                source,
            })?;

        if let Err(source) = file
            .write_all(content.as_bytes())
            .and_then(|()| file.sync_all())
        {
            let _ = fs::remove_file(&tmp_path);
            return Err(BackendError::Io {
                path: tmp_path.display().to_string(),
                source,
            });
        }
        drop(file);

        fs::rename(&tmp_path, &self.paths.dropin_path).map_err(|source| {
            let _ = fs::remove_file(&tmp_path);
            BackendError::Io {
                path: self.paths.dropin_path.display().to_string(),
                source,
            }
        })?;

        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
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
}

impl Backend for LimitsBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Limits
    }

    fn detect(&self) -> Result<BackendCapabilities, BackendError> {
        let available = self.paths.limits_d_dir.is_dir();
        Ok(BackendCapabilities {
            available,
            provider: if available {
                Some("pam_limits".to_string())
            } else {
                None
            },
            supported_features: vec![
                "limits.nofile_soft".to_string(),
                "limits.nofile_hard".to_string(),
                "limits.memlock".to_string(),
                "limits.nice".to_string(),
                "limits.rtprio".to_string(),
            ],
            warning: None,
        })
    }

    fn read_current(&self, keys: &[&str]) -> Result<BTreeMap<String, String>, BackendError> {
        let own_map = self.read_existing_dropin_map();
        let mut out = BTreeMap::new();
        for &key in keys {
            if let Some(val) = own_map.get(key) {
                out.insert(key.to_string(), val.clone());
            }
        }
        Ok(out)
    }

    fn read_defaults(
        &self,
        keys: &[&str],
    ) -> Result<BTreeMap<String, BaselineEntry>, BackendError> {
        let others = self.scan_other_defaults();
        let mut out = BTreeMap::new();
        for &key in keys {
            if let Some(entry) = others.get(key) {
                out.insert(key.to_string(), entry.clone());
            } else {
                out.insert(
                    key.to_string(),
                    BaselineEntry {
                        value: DEFAULT_VALUE.to_string(),
                        source: DefaultSource::DistroDropIn,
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
        let current_map = self.read_existing_dropin_map();
        let mut diffs = Vec::new();

        for (key, desired_value) in desired {
            let baseline_val = baseline.entries.get(key).map(|e| e.value.clone());
            if map_limit_key(key).is_none() {
                diffs.push(SettingDiff {
                    key: key.clone(),
                    scope: ApplyScope::Session,
                    action: ChangeAction::SkippedUnsupported,
                    current: None,
                    desired: Some(desired_value.clone()),
                    baseline: baseline_val,
                    reason: Some("unsupported pam_limits key".to_string()),
                });
                continue;
            }

            let current = current_map.get(key).cloned();
            let (action, target) = if desired_value == DEFAULT_VALUE {
                if current.is_some() {
                    (ChangeAction::RestoreDefault, baseline_val.clone())
                } else {
                    (ChangeAction::Unchanged, baseline_val.clone())
                }
            } else if current.as_deref() == Some(desired_value.as_str()) {
                (ChangeAction::Unchanged, Some(desired_value.clone()))
            } else {
                (ChangeAction::Set, Some(desired_value.clone()))
            };

            diffs.push(SettingDiff {
                key: key.clone(),
                scope: ApplyScope::Session,
                action,
                current,
                desired: target,
                baseline: baseline_val,
                reason: None,
            });
        }

        Ok(BackendPlan {
            backend: BackendKind::Limits,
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

        for diff in &plan.diffs {
            match diff.action {
                ChangeAction::Set => {
                    if let Some(val) = &diff.desired {
                        dropin_map.insert(diff.key.clone(), val.clone());
                        applied_keys.push(diff.key.clone());
                    }
                }
                ChangeAction::RestoreDefault => {
                    dropin_map.remove(&diff.key);
                    restored_keys.push(diff.key.clone());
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
            let content = self.render_dropin(&dropin_map);
            self.write_dropin_atomic(&content)?;
        }

        Ok(ApplyReport {
            backend: Some(BackendKind::Limits),
            applied_keys,
            restored_keys,
            skipped_keys,
            warnings: Vec::new(),
            reboot_required: false,
        })
    }

    fn rollback(&self, _baseline: &BackendBaseline) -> Result<ApplyReport, BackendError> {
        let restored_keys: Vec<String> = self.read_existing_dropin_map().into_keys().collect();
        self.remove_dropin_if_exists()?;

        Ok(ApplyReport {
            backend: Some(BackendKind::Limits),
            applied_keys: Vec::new(),
            restored_keys,
            skipped_keys: Vec::new(),
            warnings: Vec::new(),
            reboot_required: false,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LimitLine {
    domain: String,
    limit_type: String,
    item: String,
    value: String,
}

fn parse_limits_conf(content: &str) -> Vec<LimitLine> {
    let mut out = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() == 4 {
            out.push(LimitLine {
                domain: parts[0].to_string(),
                limit_type: parts[1].to_string(),
                item: parts[2].to_string(),
                value: parts[3].to_string(),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_render_limits_conf() {
        let backend = LimitsBackend::new();
        let mut map = BTreeMap::new();
        map.insert("limits.nofile_hard".to_string(), "524288".to_string());
        map.insert("limits.memlock".to_string(), "524288".to_string());

        let rendered = backend.render_dropin(&map);
        assert!(rendered.contains("@wheel - memlock 524288\n"));
        assert!(rendered.contains("@wheel hard nofile 524288\n"));

        let parsed = parse_limits_conf(&rendered);
        assert_eq!(parsed.len(), 2);
    }
}
