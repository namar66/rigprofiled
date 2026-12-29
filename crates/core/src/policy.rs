use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::backends::BackendKind;
use crate::catalog::{CatalogEntry, DEFAULT_VALUE, RiskLevel};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyConfig {
    pub max_risk: RiskLevel,
    pub allow_unsafe_overrides: bool,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            max_risk: RiskLevel::Tradeoff,
            allow_unsafe_overrides: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyMatcher {
    Exact(&'static str),
    Prefix(&'static str),
    AnyValue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DenyRule {
    pub backend: BackendKind,
    pub key: &'static str,
    pub matcher: DenyMatcher,
    pub reason: &'static str,
}

pub const DEFAULT_DENY_RULES: &[DenyRule] = &[
    DenyRule {
        backend: BackendKind::Kargs,
        key: "mitigations",
        matcher: DenyMatcher::Exact("off"),
        reason: "disables CPU speculative execution mitigations (Spectre/Meltdown/etc.)",
    },
    DenyRule {
        backend: BackendKind::Kargs,
        key: "selinux",
        matcher: DenyMatcher::Exact("0"),
        reason: "disables SELinux mandatory access control",
    },
    DenyRule {
        backend: BackendKind::Kargs,
        key: "enforcing",
        matcher: DenyMatcher::Exact("0"),
        reason: "switches SELinux into permissive mode globally",
    },
    DenyRule {
        backend: BackendKind::Kargs,
        key: "apparmor",
        matcher: DenyMatcher::Exact("0"),
        reason: "disables AppArmor mandatory access control",
    },
    DenyRule {
        backend: BackendKind::Kargs,
        key: "nokaslr",
        matcher: DenyMatcher::AnyValue,
        reason: "disables Kernel Address Space Layout Randomization (KASLR)",
    },
    DenyRule {
        backend: BackendKind::Kargs,
        key: "lockdown",
        matcher: DenyMatcher::Exact("none"),
        reason: "explicitly weakens kernel lockdown protections",
    },
    DenyRule {
        backend: BackendKind::Sysctl,
        key: "kernel.randomize_va_space",
        matcher: DenyMatcher::Exact("0"),
        reason: "disables ASLR globally across user-space processes",
    },
    DenyRule {
        backend: BackendKind::Sysctl,
        key: "kernel.yama.ptrace_scope",
        matcher: DenyMatcher::Exact("0"),
        reason: "allows unrestricted ptrace between user processes",
    },
    DenyRule {
        backend: BackendKind::Sysctl,
        key: "kernel.kptr_restrict",
        matcher: DenyMatcher::Exact("0"),
        reason: "exposes kernel pointers to unprivileged users",
    },
    DenyRule {
        backend: BackendKind::Sysctl,
        key: "kernel.unprivileged_bpf_disabled",
        matcher: DenyMatcher::Exact("0"),
        reason: "re-enables unprivileged eBPF syscall access",
    },
    DenyRule {
        backend: BackendKind::Sysctl,
        key: "fs.protected_symlinks",
        matcher: DenyMatcher::Exact("0"),
        reason: "disables symlink protection against TOCTOU attacks",
    },
    DenyRule {
        backend: BackendKind::Sysctl,
        key: "fs.protected_hardlinks",
        matcher: DenyMatcher::Exact("0"),
        reason: "disables hardlink protection",
    },
    DenyRule {
        backend: BackendKind::Limits,
        key: "limits.core",
        matcher: DenyMatcher::Prefix("unlimited"),
        reason: "unlimited core dumps can leak sensitive memory contents to disk",
    },
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("setting `{backend}:{key}={value}` is blocked by deny-list: {reason}")]
    Denied {
        backend: BackendKind,
        key: String,
        value: String,
        reason: String,
    },

    #[error(
        "setting `{backend}:{key}` has risk level `{found:?}`, which exceeds policy limit `{max_allowed:?}`"
    )]
    RiskExceeded {
        backend: BackendKind,
        key: String,
        found: RiskLevel,
        max_allowed: RiskLevel,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyVerdict {
    Allowed,
    AllowedWithWarning { reason: String },
}

#[derive(Debug, Clone)]
pub struct PolicyEngine<'a> {
    config: PolicyConfig,
    deny_rules: &'a [DenyRule],
}

impl Default for PolicyEngine<'static> {
    fn default() -> Self {
        Self::new(PolicyConfig::default())
    }
}

impl<'a> PolicyEngine<'a> {
    #[must_use]
    pub const fn new(config: PolicyConfig) -> PolicyEngine<'static> {
        PolicyEngine {
            config,
            deny_rules: DEFAULT_DENY_RULES,
        }
    }

    #[must_use]
    pub const fn with_rules(config: PolicyConfig, deny_rules: &'a [DenyRule]) -> Self {
        Self { config, deny_rules }
    }

    pub fn check(
        &self,
        backend: BackendKind,
        entry: &CatalogEntry,
        raw_value: &str,
    ) -> Result<PolicyVerdict, PolicyError> {
        let value = raw_value.trim();

        if value == DEFAULT_VALUE {
            return Ok(PolicyVerdict::Allowed);
        }

        if let Some(rule) = self.find_matching_deny_rule(backend, &entry.key, value) {
            if self.config.allow_unsafe_overrides {
                return Ok(PolicyVerdict::AllowedWithWarning {
                    reason: format!("unsafe override applied: {}", rule.reason),
                });
            }
            return Err(PolicyError::Denied {
                backend,
                key: entry.key.clone(),
                value: value.to_string(),
                reason: rule.reason.to_string(),
            });
        }

        if entry.risk > self.config.max_risk {
            return Err(PolicyError::RiskExceeded {
                backend,
                key: entry.key.clone(),
                found: entry.risk,
                max_allowed: self.config.max_risk,
            });
        }

        Ok(PolicyVerdict::Allowed)
    }

    pub fn check_raw(
        &self,
        backend: BackendKind,
        key: &str,
        raw_value: &str,
    ) -> Result<PolicyVerdict, PolicyError> {
        let value = raw_value.trim();

        if value == DEFAULT_VALUE {
            return Ok(PolicyVerdict::Allowed);
        }

        if let Some(rule) = self.find_matching_deny_rule(backend, key, value) {
            if self.config.allow_unsafe_overrides {
                return Ok(PolicyVerdict::AllowedWithWarning {
                    reason: format!("unsafe override applied: {}", rule.reason),
                });
            }
            return Err(PolicyError::Denied {
                backend,
                key: key.to_string(),
                value: value.to_string(),
                reason: rule.reason.to_string(),
            });
        }

        Ok(PolicyVerdict::Allowed)
    }

    fn find_matching_deny_rule(
        &self,
        backend: BackendKind,
        key: &str,
        value: &str,
    ) -> Option<&'a DenyRule> {
        self.deny_rules.iter().find(|rule| {
            rule.backend == backend
                && rule.key == key
                && match rule.matcher {
                    DenyMatcher::Exact(blocked) => value.eq_ignore_ascii_case(blocked),
                    DenyMatcher::Prefix(prefix) => value
                        .to_ascii_lowercase()
                        .starts_with(&prefix.to_ascii_lowercase()),
                    DenyMatcher::AnyValue => true,
                }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backends::ApplyScope;
    use crate::catalog::ValueType;

    fn sample_entry(key: &str, risk: RiskLevel) -> CatalogEntry {
        CatalogEntry {
            key: key.to_string(),
            category: "test".to_string(),
            label: "Test".to_string(),
            path: None,
            value_type: ValueType::Int,
            min: Some(0),
            max: Some(100),
            allowed_values: vec![],
            scope: ApplyScope::RuntimeAndBoot,
            risk,
            description: String::new(),
            presets: vec![],
        }
    }

    #[test]
    fn default_value_is_always_allowed() {
        let engine = PolicyEngine::new(PolicyConfig {
            max_risk: RiskLevel::Safe,
            allow_unsafe_overrides: false,
        });
        let entry = sample_entry("kernel.yama.ptrace_scope", RiskLevel::Expert);
        assert_eq!(
            engine.check(BackendKind::Sysctl, &entry, "default"),
            Ok(PolicyVerdict::Allowed)
        );
    }

    #[test]
    fn deny_list_blocks_even_safe_risk() {
        let engine = PolicyEngine::default();
        let entry = sample_entry("kernel.yama.ptrace_scope", RiskLevel::Safe);
        let err = engine.check(BackendKind::Sysctl, &entry, "0").unwrap_err();
        assert!(matches!(err, PolicyError::Denied { .. }));
    }

    #[test]
    fn risk_level_is_enforced() {
        let engine = PolicyEngine::new(PolicyConfig {
            max_risk: RiskLevel::Tradeoff,
            allow_unsafe_overrides: false,
        });
        let entry = sample_entry("khugepaged.pages_to_scan", RiskLevel::Expert);
        let err = engine
            .check(BackendKind::Sysfs, &entry, "1024")
            .unwrap_err();
        assert!(matches!(err, PolicyError::RiskExceeded { .. }));
    }
}
