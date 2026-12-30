use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::backends::BackendKind;
use crate::catalog::{CatalogEntry, DEFAULT_VALUE, RiskLevel};

/// Configuration controlling risk thresholds and deny-list overrides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyConfig {
    /// Maximum allowed [`RiskLevel`] for requested settings.
    pub max_risk: RiskLevel,
    /// Explicit opt-in allowing unsafe deny-list overrides with a warning.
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

/// Value matching strategy for a [`DenyRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyMatcher {
    /// Matches an exact string value.
    Exact(&'static str),
    /// Matches any value starting with the given prefix.
    Prefix(&'static str),
    /// Matches any value for the rule's key.
    AnyValue,
}

/// Hard safety rule prohibiting a dangerous backend/key/value combination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DenyRule {
    /// Backend to which the rule applies.
    pub backend: BackendKind,
    /// Setting key matched by the rule.
    pub key: &'static str,
    /// Matcher determining which values are denied.
    pub matcher: DenyMatcher,
    /// Explanation shown when the rule triggers.
    pub reason: &'static str,
}

/// Built-in default safety deny-list enforced by [`PolicyEngine`].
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

/// Errors returned when a setting violates policy rules.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    /// The setting matched a hard deny-list rule.
    #[error("setting `{backend}:{key}={value}` is blocked by deny-list: {reason}")]
    Denied {
        /// Target backend.
        backend: BackendKind,
        /// Denied setting key.
        key: String,
        /// Denied value.
        value: String,
        /// Reason the rule denied this value.
        reason: String,
    },

    /// The setting's risk level exceeds the profile's maximum allowed risk.
    #[error(
        "setting `{backend}:{key}` has risk level `{found:?}`, which exceeds policy limit `{max_allowed:?}`"
    )]
    RiskExceeded {
        /// Target backend.
        backend: BackendKind,
        /// Setting key.
        key: String,
        /// Risk level defined in the catalog.
        found: RiskLevel,
        /// Maximum risk level allowed by the policy configuration.
        max_allowed: RiskLevel,
    },
}

/// Outcome of evaluating a setting against the policy engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyVerdict {
    /// Setting is permitted without warnings.
    Allowed,
    /// Setting is permitted due to `allow_unsafe_overrides`, accompanied by a warning.
    AllowedWithWarning {
        /// Warning message describing the overridden rule.
        reason: String,
    },
}

/// Evaluates settings against risk thresholds and deny-list rules.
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
    /// Creates a policy engine using [`DEFAULT_DENY_RULES`].
    #[must_use]
    pub const fn new(config: PolicyConfig) -> PolicyEngine<'static> {
        PolicyEngine {
            config,
            deny_rules: DEFAULT_DENY_RULES,
        }
    }

    /// Creates a policy engine with a custom slice of deny-list rules.
    #[must_use]
    pub const fn with_rules(config: PolicyConfig, deny_rules: &'a [DenyRule]) -> Self {
        Self { config, deny_rules }
    }

    /// Checks a cataloged setting's risk level and deny-list rules for `raw_value`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if the setting exceeds `max_risk` or triggers a deny rule.
    pub fn check(
        &self,
        backend: BackendKind,
        entry: &CatalogEntry,
        raw_value: &str,
    ) -> Result<PolicyVerdict, PolicyError> {
        if raw_value == DEFAULT_VALUE {
            return Ok(PolicyVerdict::Allowed);
        }

        let value = raw_value.trim();
        let mut override_warning = None;

        if let Some(rule) = self.find_matching_deny_rule(backend, &entry.key, value) {
            if self.config.allow_unsafe_overrides {
                override_warning = Some(format!("unsafe override applied: {}", rule.reason));
            } else {
                return Err(PolicyError::Denied {
                    backend,
                    key: entry.key.clone(),
                    value: value.to_string(),
                    reason: rule.reason.to_string(),
                });
            }
        }

        if entry.risk > self.config.max_risk {
            return Err(PolicyError::RiskExceeded {
                backend,
                key: entry.key.clone(),
                found: entry.risk,
                max_allowed: self.config.max_risk,
            });
        }

        if let Some(reason) = override_warning {
            return Ok(PolicyVerdict::AllowedWithWarning { reason });
        }

        Ok(PolicyVerdict::Allowed)
    }

    /// Checks a raw `(backend, key, raw_value)` tuple against the deny-list without risk metadata.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::Denied`] if a deny rule matches and unsafe overrides are disabled.
    pub fn check_raw(
        &self,
        backend: BackendKind,
        key: &str,
        raw_value: &str,
    ) -> Result<PolicyVerdict, PolicyError> {
        if raw_value == DEFAULT_VALUE {
            return Ok(PolicyVerdict::Allowed);
        }

        let value = raw_value.trim();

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
                    DenyMatcher::Exact(blocked) => {
                        value.eq_ignore_ascii_case(blocked)
                            || matches!(
                                (blocked.parse::<i64>(), value.parse::<i64>()),
                                (Ok(b_int), Ok(v_int)) if b_int == v_int
                            )
                    }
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

    #[test]
    fn deny_list_blocks_non_canonical_zero_representations() {
        let engine = PolicyEngine::default();
        let entry = sample_entry("kernel.kptr_restrict", RiskLevel::Safe);
        for val in ["0", "00", "+0", "-0", " 0 "] {
            let err = engine.check(BackendKind::Sysctl, &entry, val).unwrap_err();
            assert!(
                matches!(err, PolicyError::Denied { .. }),
                "expected `{val:?}` to be denied"
            );
        }
    }

    #[test]
    fn whitespace_padded_default_does_not_bypass_policy() {
        let engine = PolicyEngine::new(PolicyConfig {
            max_risk: RiskLevel::Safe,
            allow_unsafe_overrides: false,
        });
        let entry = sample_entry("khugepaged.pages_to_scan", RiskLevel::Expert);
        for val in [" default ", "default\n", "\tdefault"] {
            let err = engine.check(BackendKind::Sysfs, &entry, val).unwrap_err();
            assert!(matches!(err, PolicyError::RiskExceeded { .. }));
        }
    }

    #[test]
    fn unsafe_override_does_not_bypass_max_risk() {
        let engine = PolicyEngine::new(PolicyConfig {
            max_risk: RiskLevel::Safe,
            allow_unsafe_overrides: true,
        });
        let entry = sample_entry("kernel.yama.ptrace_scope", RiskLevel::Expert);
        let err = engine.check(BackendKind::Sysctl, &entry, "0").unwrap_err();
        assert!(matches!(err, PolicyError::RiskExceeded { .. }));
    }
}
