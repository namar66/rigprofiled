use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::Command;

use crate::backends::{
    ApplyReport, ApplyScope, Backend, BackendBaseline, BackendCapabilities, BackendError,
    BackendKind, BackendPlan, BaselineEntry, ChangeAction, DefaultSource, SettingDiff,
};
use crate::catalog::DEFAULT_VALUE;

/// Drop-in filename owned by `rigprofiled`.
pub const DROPIN_FILENAME: &str = "90-rigprofiled.conf";

/// Default path to the managed `resolved.conf.d` drop-in file.
pub const DEFAULT_DROPIN_PATH: &str = "/etc/systemd/resolved.conf.d/90-rigprofiled.conf";

/// Configurable filesystem paths and binaries for [`NetworkResolverBackend`].
#[derive(Debug, Clone)]
pub struct ResolverPaths {
    /// Path to the managed `90-rigprofiled.conf` drop-in file.
    pub dropin_path: PathBuf,
    /// Configuration directories searched in `systemd-resolved` priority order.
    pub search_dirs: Vec<(PathBuf, DefaultSource)>,
    /// Path to the `systemctl` binary used to reload `systemd-resolved`.
    pub systemctl_bin: PathBuf,
    /// Path to the `systemd-resolved` daemon binary for availability detection.
    pub resolved_bin: PathBuf,
}

impl Default for ResolverPaths {
    fn default() -> Self {
        Self {
            dropin_path: PathBuf::from(DEFAULT_DROPIN_PATH),
            search_dirs: vec![
                (
                    PathBuf::from("/usr/lib/systemd/resolved.conf.d"),
                    DefaultSource::DistroDropIn,
                ),
                (
                    PathBuf::from("/run/systemd/resolved.conf.d"),
                    DefaultSource::SystemCustomDropIn,
                ),
                (
                    PathBuf::from("/etc/systemd/resolved.conf.d"),
                    DefaultSource::SystemCustomDropIn,
                ),
            ],
            systemctl_bin: PathBuf::from("/usr/bin/systemctl"),
            resolved_bin: PathBuf::from("/usr/lib/systemd/systemd-resolved"),
        }
    }
}

fn map_intent_to_resolved_key(intent: &str) -> Option<&'static str> {
    match intent {
        "dns.dnssec" => Some("DNSSEC"),
        "dns.over_tls" => Some("DNSOverTLS"),
        "dns.mdns" => Some("MulticastDNS"),
        "dns.llmnr" => Some("LLMNR"),
        "dns.cache" => Some("Cache"),
        _ => None,
    }
}

fn map_resolved_to_intent_key(resolved_key: &str) -> Option<&'static str> {
    match resolved_key {
        "DNSSEC" => Some("dns.dnssec"),
        "DNSOverTLS" => Some("dns.over_tls"),
        "MulticastDNS" => Some("dns.mdns"),
        "LLMNR" => Some("dns.llmnr"),
        "Cache" => Some("dns.cache"),
        _ => None,
    }
}

/// Backend for intent-based DNS configuration via `systemd-resolved`.
#[derive(Debug, Clone, Default)]
pub struct NetworkResolverBackend {
    paths: ResolverPaths,
}

impl NetworkResolverBackend {
    /// Creates a new backend using standard system paths.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new backend using custom paths (useful for testing).
    #[must_use]
    pub fn with_paths(paths: ResolverPaths) -> Self {
        Self { paths }
    }

    fn read_existing_dropin_map(&self) -> BTreeMap<String, String> {
        let Ok(content) = fs::read_to_string(&self.paths.dropin_path) else {
            return BTreeMap::new();
        };
        parse_resolved_conf(&content)
            .into_iter()
            .filter_map(|(k, v)| Some((map_resolved_to_intent_key(&k)?.to_string(), v)))
            .collect()
    }

    fn scan_other_defaults(&self) -> BTreeMap<String, BaselineEntry> {
        let mut resolved = BTreeMap::new();
        let own_name = self.paths.dropin_path.file_name();

        for (dir, source_kind) in &self.paths.search_dirs {
            let Ok(read_dir) = fs::read_dir(dir) else {
                continue;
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
                for (k, v) in parse_resolved_conf(&content) {
                    if let Some(intent) = map_resolved_to_intent_key(&k) {
                        resolved.insert(
                            intent.to_string(),
                            BaselineEntry {
                                value: v,
                                source: *source_kind,
                                origin_path: Some(file.display().to_string()),
                            },
                        );
                    }
                }
            }
        }

        resolved
    }

    fn render_dropin(entries: &BTreeMap<String, String>) -> String {
        let mut out = String::from(
            "# Managed by rigprofiled. Do not edit manually.\n\
 [Resolve]\n",
        );
        for (intent, value) in entries {
            if let Some(key) = map_intent_to_resolved_key(intent) {
                out.push_str(key);
                out.push('=');
                out.push_str(value);
                out.push('\n');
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

    fn reload_resolved(&self) -> Result<(), BackendError> {
        let output = Command::new(&self.paths.systemctl_bin)
            .args(["try-reload-or-restart", "systemd-resolved.service"])
            .output()
            .map_err(|source| BackendError::Io {
                path: self.paths.systemctl_bin.display().to_string(),
                source,
            })?;

        if !output.status.success() {
            return Err(BackendError::CommandFailed {
                command: "systemctl try-reload-or-restart systemd-resolved.service".to_string(),
                status: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(())
    }
}

impl Backend for NetworkResolverBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::NetworkResolver
    }

    fn detect(&self) -> Result<BackendCapabilities, BackendError> {
        let available = self.paths.resolved_bin.exists() && self.paths.systemctl_bin.exists();
        Ok(BackendCapabilities {
            available,
            provider: if available {
                Some("systemd-resolved".to_string())
            } else {
                None
            },
            supported_features: vec![
                "dns.dnssec".to_string(),
                "dns.over_tls".to_string(),
                "dns.mdns".to_string(),
                "dns.llmnr".to_string(),
                "dns.cache".to_string(),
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
            if map_intent_to_resolved_key(key).is_none() {
                diffs.push(SettingDiff {
                    key: key.clone(),
                    scope: ApplyScope::RuntimeAndBoot,
                    action: ChangeAction::SkippedUnsupported,
                    current: None,
                    desired: Some(desired_value.clone()),
                    baseline: baseline_val,
                    reason: Some("unsupported systemd-resolved intent key".to_string()),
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
                scope: ApplyScope::RuntimeAndBoot,
                action,
                current,
                desired: target,
                baseline: baseline_val,
                reason: None,
            });
        }

        Ok(BackendPlan {
            backend: BackendKind::NetworkResolver,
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
            let content = Self::render_dropin(&dropin_map);
            self.write_dropin_atomic(&content)?;
        }

        if !applied_keys.is_empty() || !restored_keys.is_empty() {
            self.reload_resolved()?;
        }

        Ok(ApplyReport {
            backend: Some(BackendKind::NetworkResolver),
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
        if !restored_keys.is_empty() {
            self.reload_resolved()?;
        }

        Ok(ApplyReport {
            backend: Some(BackendKind::NetworkResolver),
            applied_keys: Vec::new(),
            restored_keys,
            skipped_keys: Vec::new(),
            warnings: Vec::new(),
            reboot_required: false,
        })
    }
}

fn parse_resolved_conf(content: &str) -> Vec<(String, String)> {
    let mut in_resolve = false;
    let mut out = Vec::new();

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_resolve = line.eq_ignore_ascii_case("[Resolve]");
            continue;
        }
        if !in_resolve {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if !key.is_empty() && !val.is_empty() {
                out.push((key.to_string(), val.to_string()));
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_render_resolved_dropin() {
        let mut map = BTreeMap::new();
        map.insert("dns.dnssec".to_string(), "yes".to_string());
        map.insert("dns.over_tls".to_string(), "yes".to_string());
        map.insert("dns.llmnr".to_string(), "no".to_string());

        let rendered = NetworkResolverBackend::render_dropin(&map);
        assert!(rendered.contains("[Resolve]\n"));
        assert!(rendered.contains("DNSSEC=yes\n"));
        assert!(rendered.contains("DNSOverTLS=yes\n"));
        assert!(rendered.contains("LLMNR=no\n"));

        let parsed = parse_resolved_conf(&rendered);
        assert_eq!(parsed.len(), 3);
    }
}
