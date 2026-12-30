use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::backends::{
    ApplyReport, ApplyScope, Backend, BackendBaseline, BackendCapabilities, BackendError,
    BackendKind, BackendPlan, BaselineEntry, ChangeAction, DefaultSource, SettingDiff,
};
use crate::catalog::{DEFAULT_VALUE, is_valid_catalog_key};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KargsProvider {
    RpmOstree,
    Grubby,
}

/// Configurable filesystem paths used by [`KargsBackend`].
#[derive(Debug, Clone)]
pub struct KargsPaths {
    /// Path to the active kernel command line file (`/proc/cmdline`).
    pub cmdline_path: PathBuf,
    /// Path to the `rpm-ostree` binary.
    pub rpm_ostree_bin: PathBuf,
    /// Path to the `grubby` binary.
    pub grubby_bin: PathBuf,
    /// Marker file indicating an ostree-booted system (`/run/ostree-booted`).
    pub ostree_marker: PathBuf,
}

impl Default for KargsPaths {
    fn default() -> Self {
        Self {
            cmdline_path: PathBuf::from("/proc/cmdline"),
            rpm_ostree_bin: PathBuf::from("/usr/bin/rpm-ostree"),
            grubby_bin: PathBuf::from("/usr/sbin/grubby"),
            ostree_marker: PathBuf::from("/run/ostree-booted"),
        }
    }
}

/// Backend for managing kernel command-line arguments (requires reboot).
#[derive(Debug, Clone, Default)]
pub struct KargsBackend {
    paths: KargsPaths,
}

impl KargsBackend {
    /// Creates a new backend using standard system paths.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new backend using custom paths (useful for testing).
    #[must_use]
    pub fn with_paths(paths: KargsPaths) -> Self {
        Self { paths }
    }

    fn detect_provider(&self) -> Option<KargsProvider> {
        if self.paths.ostree_marker.exists() && self.paths.rpm_ostree_bin.exists() {
            Some(KargsProvider::RpmOstree)
        } else if self.paths.grubby_bin.exists() {
            Some(KargsProvider::Grubby)
        } else {
            None
        }
    }

    fn read_cmdline_map(&self) -> BTreeMap<String, String> {
        let Ok(raw) = fs::read_to_string(&self.paths.cmdline_path) else {
            return BTreeMap::new();
        };
        parse_cmdline(&raw)
    }

    fn run_command(bin: &Path, args: &[String]) -> Result<(), BackendError> {
        let output = Command::new(bin)
            .args(args)
            .output()
            .map_err(|source| BackendError::Io {
                path: bin.display().to_string(),
                source,
            })?;

        if !output.status.success() {
            return Err(BackendError::CommandFailed {
                command: format!("{} {}", bin.display(), args.join(" ")),
                status: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(())
    }

    fn apply_kv_change(
        &self,
        provider: KargsProvider,
        updates: &[(String, Option<String>)],
    ) -> Result<(), BackendError> {
        if updates.is_empty() {
            return Ok(());
        }

        for (key, maybe_val) in updates {
            validate_karg_token(key, maybe_val.as_deref())?;
        }

        match provider {
            KargsProvider::RpmOstree => {
                let mut args = vec!["kargs".to_string()];
                for (key, maybe_val) in updates {
                    match maybe_val {
                        Some(val) => args.push(format!("--replace={key}={val}")),
                        None => args.push(format!("--delete-if-present={key}")),
                    }
                }
                Self::run_command(&self.paths.rpm_ostree_bin, &args)
            }
            KargsProvider::Grubby => {
                let mut to_add = Vec::new();
                let mut to_remove = Vec::new();
                for (key, maybe_val) in updates {
                    match maybe_val {
                        Some(val) => to_add.push(format!("{key}={val}")),
                        None => to_remove.push(key.clone()),
                    }
                }

                let mut args = vec!["--update-kernel=ALL".to_string()];
                if !to_remove.is_empty() {
                    args.push(format!("--remove-args={}", to_remove.join(" ")));
                }
                if !to_add.is_empty() {
                    args.push(format!("--args={}", to_add.join(" ")));
                }
                Self::run_command(&self.paths.grubby_bin, &args)
            }
        }
    }
}

fn validate_karg_token(key: &str, value: Option<&str>) -> Result<(), BackendError> {
    if !is_valid_catalog_key(key) {
        return Err(BackendError::Parse {
            backend: BackendKind::Kargs,
            message: format!("invalid kernel argument key `{key}`"),
        });
    }
    if let Some(val) = value
        && (val.is_empty()
            || val
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || c == '"' || c == '\''))
    {
        return Err(BackendError::Parse {
            backend: BackendKind::Kargs,
            message: format!("invalid kernel argument value for `{key}`"),
        });
    }
    Ok(())
}

impl Backend for KargsBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Kargs
    }

    fn detect(&self) -> Result<BackendCapabilities, BackendError> {
        let provider = self.detect_provider();
        let name = match provider {
            Some(KargsProvider::RpmOstree) => Some("rpm-ostree".to_string()),
            Some(KargsProvider::Grubby) => Some("grubby".to_string()),
            None => None,
        };

        Ok(BackendCapabilities {
            available: provider.is_some() && self.paths.cmdline_path.exists(),
            provider: name,
            supported_features: Vec::new(),
            warning: None,
        })
    }

    fn read_current(&self, keys: &[&str]) -> Result<BTreeMap<String, String>, BackendError> {
        let cmdline = self.read_cmdline_map();
        let mut out = BTreeMap::new();
        for &key in keys {
            if let Some(val) = cmdline.get(key) {
                out.insert(key.to_string(), val.clone());
            }
        }
        Ok(out)
    }

    fn read_defaults(
        &self,
        keys: &[&str],
    ) -> Result<BTreeMap<String, BaselineEntry>, BackendError> {
        let cmdline = self.read_cmdline_map();
        let mut out = BTreeMap::new();
        for &key in keys {
            let value = cmdline
                .get(key)
                .cloned()
                .unwrap_or_else(|| DEFAULT_VALUE.to_string());
            out.insert(
                key.to_string(),
                BaselineEntry {
                    value,
                    source: DefaultSource::CapturedSnapshot,
                    origin_path: Some(self.paths.cmdline_path.display().to_string()),
                },
            );
        }
        Ok(out)
    }

    fn plan(
        &self,
        desired: &BTreeMap<String, String>,
        baseline: &BackendBaseline,
    ) -> Result<BackendPlan, BackendError> {
        let cmdline = self.read_cmdline_map();
        let mut diffs = Vec::new();
        let mut any_change = false;

        for (key, desired_value) in desired {
            let current = cmdline.get(key).cloned();
            let baseline_val = baseline.entries.get(key).map(|e| e.value.clone());

            let (action, target) = if desired_value == DEFAULT_VALUE {
                let target_base = baseline_val.clone();
                let cur_cmp = current.as_deref().unwrap_or(DEFAULT_VALUE);
                let base_cmp = target_base.as_deref().unwrap_or(DEFAULT_VALUE);
                if cur_cmp == base_cmp {
                    (ChangeAction::Unchanged, target_base)
                } else {
                    any_change = true;
                    (ChangeAction::RestoreDefault, target_base)
                }
            } else if current.as_deref() == Some(desired_value.as_str()) {
                (ChangeAction::Unchanged, Some(desired_value.clone()))
            } else {
                any_change = true;
                (ChangeAction::Set, Some(desired_value.clone()))
            };

            diffs.push(SettingDiff {
                key: key.clone(),
                scope: ApplyScope::Boot,
                action,
                current,
                desired: target,
                baseline: baseline_val,
                reason: None,
            });
        }

        Ok(BackendPlan {
            backend: BackendKind::Kargs,
            diffs,
            requires_reboot: any_change,
            target_dropin: None,
        })
    }

    fn apply(&self, plan: &BackendPlan) -> Result<ApplyReport, BackendError> {
        let provider = self
            .detect_provider()
            .ok_or_else(|| BackendError::Unavailable {
                backend: BackendKind::Kargs,
                reason: "neither rpm-ostree nor grubby was found".to_string(),
            })?;

        let mut updates = Vec::new();
        let mut applied_keys = Vec::new();
        let mut restored_keys = Vec::new();
        let mut skipped_keys = Vec::new();

        for diff in &plan.diffs {
            match diff.action {
                ChangeAction::Set => {
                    if let Some(val) = &diff.desired {
                        updates.push((diff.key.clone(), Some(val.clone())));
                        applied_keys.push(diff.key.clone());
                    }
                }
                ChangeAction::RestoreDefault => {
                    let restore_val = diff
                        .baseline
                        .as_deref()
                        .filter(|v| *v != DEFAULT_VALUE)
                        .map(ToOwned::to_owned);
                    updates.push((diff.key.clone(), restore_val));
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

        self.apply_kv_change(provider, &updates)?;
        let reboot_required = !applied_keys.is_empty() || !restored_keys.is_empty();

        Ok(ApplyReport {
            backend: Some(BackendKind::Kargs),
            applied_keys,
            restored_keys,
            skipped_keys,
            warnings: Vec::new(),
            reboot_required,
        })
    }

    fn rollback(&self, baseline: &BackendBaseline) -> Result<ApplyReport, BackendError> {
        let provider = self
            .detect_provider()
            .ok_or_else(|| BackendError::Unavailable {
                backend: BackendKind::Kargs,
                reason: "neither rpm-ostree nor grubby was found".to_string(),
            })?;

        let mut updates = Vec::new();
        let mut restored_keys = Vec::new();

        for (key, entry) in &baseline.entries {
            let restore_val = if entry.value == DEFAULT_VALUE {
                None
            } else {
                Some(entry.value.clone())
            };
            updates.push((key.clone(), restore_val));
            restored_keys.push(key.clone());
        }

        self.apply_kv_change(provider, &updates)?;

        Ok(ApplyReport {
            backend: Some(BackendKind::Kargs),
            applied_keys: Vec::new(),
            restored_keys,
            skipped_keys: Vec::new(),
            warnings: Vec::new(),
            reboot_required: !updates.is_empty(),
        })
    }
}

fn parse_cmdline(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for token in raw.split_whitespace() {
        if let Some((k, v)) = token.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        } else {
            map.insert(token.to_string(), String::new());
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cmdline_handles_key_value_and_flags() {
        let cmdline = "BOOT_IMAGE=/vmlinuz root=UUID=1234 quiet preempt=full mitigations=auto\n";
        let parsed = parse_cmdline(cmdline);
        assert_eq!(parsed.get("preempt").map(String::as_str), Some("full"));
        assert_eq!(parsed.get("quiet").map(String::as_str), Some(""));
        assert_eq!(parsed.get("mitigations").map(String::as_str), Some("auto"));
    }

    #[test]
    fn rejects_whitespace_and_quote_injection_in_kargs() {
        assert!(validate_karg_token("preempt", Some("full")).is_ok());
        assert!(validate_karg_token("preempt", None).is_ok());
        assert!(validate_karg_token("preempt", Some("full selinux=0")).is_err());
        assert!(validate_karg_token("preempt", Some("full\nmitigations=off")).is_err());
        assert!(validate_karg_token("preempt", Some("\"full\"")).is_err());
        assert!(validate_karg_token("bad=key", Some("1")).is_err());
    }
}
