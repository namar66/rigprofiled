use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::backends::{ApplyReport, Backend, BackendError, BackendKind, BackendPlan};
use crate::baseline::BaselineStore;
use crate::catalog::{Catalog, CatalogError};
use crate::policy::{PolicyEngine, PolicyError, PolicyVerdict};

/// Map of backend identifiers to desired `key -> value` settings.
pub type ProfileSettings = BTreeMap<BackendKind, BTreeMap<String, String>>;

/// Complete dry-run plan spanning all active backends.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionPlan {
    /// Name of the target profile being planned.
    pub profile_name: String,
    /// Per-backend plans in execution order.
    pub plans: Vec<BackendPlan>,
    /// Non-fatal warnings collected during validation and planning.
    pub warnings: Vec<String>,
    /// Whether applying this transaction requires a system reboot.
    pub requires_reboot: bool,
}

impl TransactionPlan {
    /// Returns `true` if any backend plan contains effective changes.
    #[must_use]
    pub fn has_changes(&self) -> bool {
        self.plans.iter().any(BackendPlan::has_changes)
    }
}

/// Summary report returned after applying a [`TransactionPlan`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TransactionReport {
    /// Name of the profile that was applied.
    pub profile_name: String,
    /// Per-backend apply reports in execution order.
    pub reports: Vec<ApplyReport>,
    /// Non-fatal warnings emitted during planning or application.
    pub warnings: Vec<String>,
    /// Whether a system reboot is required for all changes to take effect.
    pub reboot_required: bool,
}

/// Errors returned by [`TransactionRunner`].
#[derive(Debug, Error)]
pub enum TransactionError {
    /// A setting failed catalog lookup or value validation.
    #[error("catalog validation failed for `{backend}:{key}`: {source}")]
    Catalog {
        /// Target backend.
        backend: BackendKind,
        /// Invalid setting key.
        key: String,
        /// Underlying catalog error.
        #[source]
        source: Box<CatalogError>,
    },

    /// A setting was rejected by the policy engine.
    #[error("policy check failed: {0}")]
    Policy(#[from] PolicyError),

    /// A profile referenced a backend not registered in this runner.
    #[error("backend `{backend}` is not registered in this runner")]
    UnregisteredBackend {
        /// Missing backend identifier.
        backend: BackendKind,
    },

    /// An underlying backend operation failed.
    #[error(transparent)]
    Backend(#[from] BackendError),

    /// Applying one backend failed and previously applied backends were rolled back in LIFO order.
    #[error(
        "apply failed on backend `{failed_backend}` ({apply_error}); rollback of previously applied backends: {rollback_summary}"
    )]
    ApplyFailedWithRollback {
        /// Backend whose `apply` call failed.
        failed_backend: BackendKind,
        /// Error message from the failed backend.
        apply_error: String,
        /// Summary of the LIFO rollback attempt.
        rollback_summary: String,
        /// Any errors encountered while rolling back previously applied backends.
        rollback_errors: Vec<String>,
    },
}

/// Orchestrates validation, baseline capture, planning, apply, and LIFO rollback across backends.
pub struct TransactionRunner<'a> {
    catalog: &'a Catalog,
    policy: &'a PolicyEngine<'a>,
    backends: BTreeMap<BackendKind, Box<dyn Backend>>,
}

impl<'a> TransactionRunner<'a> {
    /// Creates a new transaction runner backed by `catalog` and `policy`.
    #[must_use]
    pub fn new(catalog: &'a Catalog, policy: &'a PolicyEngine<'a>) -> Self {
        Self {
            catalog,
            policy,
            backends: BTreeMap::new(),
        }
    }

    /// Registers a backend implementation, replacing any previous one of the same kind.
    pub fn register_backend(&mut self, backend: Box<dyn Backend>) {
        self.backends.insert(backend.kind(), backend);
    }

    /// Validates all settings against the catalog and policy engine without modifying the system.
    ///
    /// # Errors
    ///
    /// Returns [`TransactionError`] if any setting fails catalog or policy validation.
    pub fn validate(&self, settings: &ProfileSettings) -> Result<Vec<String>, TransactionError> {
        let mut warnings = Vec::new();

        for (&backend_kind, kv) in settings {
            for (key, value) in kv {
                let entry = self
                    .catalog
                    .validate_setting(backend_kind, key, value)
                    .map_err(|source| TransactionError::Catalog {
                        backend: backend_kind,
                        key: key.clone(),
                        source: Box::new(source),
                    })?;

                match self.policy.check(backend_kind, entry, value)? {
                    PolicyVerdict::Allowed => {}
                    PolicyVerdict::AllowedWithWarning { reason } => {
                        warnings.push(format!("{backend_kind}:{key}={value}: {reason}"));
                    }
                }
            }
        }

        Ok(warnings)
    }

    /// Captures missing default values into `baseline` without overwriting existing entries.
    ///
    /// # Errors
    ///
    /// Returns [`TransactionError`] if a referenced backend is unregistered or reading defaults fails.
    pub fn ensure_baseline(
        &self,
        settings: &ProfileSettings,
        baseline: &mut BaselineStore,
        kernel_release: Option<&str>,
    ) -> Result<Vec<String>, TransactionError> {
        let mut warnings = Vec::new();

        for (&backend_kind, kv) in settings {
            let backend =
                self.backends
                    .get(&backend_kind)
                    .ok_or(TransactionError::UnregisteredBackend {
                        backend: backend_kind,
                    })?;

            let caps = backend.detect()?;
            if !caps.available {
                warnings.push(format!(
                    "backend `{backend_kind}` is unavailable: skipping baseline capture"
                ));
                continue;
            }
            if let Some(warn) = caps.warning {
                warnings.push(format!("{backend_kind}: {warn}"));
            }

            let backend_baseline = baseline.entry_mut(backend_kind);
            if backend_baseline.kernel_release.is_none() {
                backend_baseline.kernel_release = kernel_release.map(ToOwned::to_owned);
            }

            let missing_keys: Vec<&str> = kv
                .keys()
                .map(String::as_str)
                .filter(|k| !backend_baseline.entries.contains_key(*k))
                .collect();

            if missing_keys.is_empty() {
                continue;
            }

            let defaults = backend.read_defaults(&missing_keys)?;
            for (key, entry) in defaults {
                backend_baseline.entries.entry(key).or_insert(entry);
            }
        }

        Ok(warnings)
    }

    /// Validates `settings`, captures missing baseline defaults, and builds a declarative plan.
    ///
    /// Previously managed keys present in `baseline` (and still in the catalog) that are omitted
    /// from `settings` are automatically expanded to `"default"`.
    ///
    /// # Errors
    ///
    /// Returns [`TransactionError`] if validation, baseline capture, or backend planning fails.
    pub fn plan(
        &self,
        profile_name: &str,
        settings: &ProfileSettings,
        baseline: &mut BaselineStore,
        kernel_release: Option<&str>,
    ) -> Result<TransactionPlan, TransactionError> {
        let mut warnings = self.validate(settings)?;
        warnings.extend(self.ensure_baseline(settings, baseline, kernel_release)?);

        let effective_settings = expand_with_managed_defaults(settings, baseline, self.catalog);

        let mut plans = Vec::new();
        let mut requires_reboot = false;

        for (&backend_kind, kv) in &effective_settings {
            let backend =
                self.backends
                    .get(&backend_kind)
                    .ok_or(TransactionError::UnregisteredBackend {
                        backend: backend_kind,
                    })?;

            let caps = backend.detect()?;
            if !caps.available {
                continue;
            }

            let backend_baseline = baseline.get(backend_kind).cloned().unwrap_or_default();

            let backend_plan = backend.plan(kv, &backend_baseline)?;
            requires_reboot |= backend_plan.requires_reboot;
            plans.push(backend_plan);
        }

        Ok(TransactionPlan {
            profile_name: profile_name.to_string(),
            plans,
            warnings,
            requires_reboot,
        })
    }

    /// Applies `tx_plan` sequentially, rolling back previously applied backends in LIFO order on failure.
    ///
    /// # Errors
    ///
    /// Returns [`TransactionError`] if a backend is unregistered or any apply call fails.
    pub fn apply(
        &self,
        tx_plan: &TransactionPlan,
        baseline: &BaselineStore,
    ) -> Result<TransactionReport, TransactionError> {
        let mut applied_backends: Vec<BackendKind> = Vec::new();
        let mut reports = Vec::new();
        let mut warnings = tx_plan.warnings.clone();
        let mut reboot_required = false;

        for plan in &tx_plan.plans {
            if !plan.has_changes() {
                continue;
            }

            let backend =
                self.backends
                    .get(&plan.backend)
                    .ok_or(TransactionError::UnregisteredBackend {
                        backend: plan.backend,
                    })?;

            match backend.apply(plan) {
                Ok(report) => {
                    applied_backends.push(plan.backend);
                    reboot_required |= report.reboot_required;
                    warnings.extend(report.warnings.clone());
                    reports.push(report);
                }
                Err(apply_err) => {
                    let (rollback_summary, rollback_errors) =
                        self.rollback_subset(&applied_backends, baseline);

                    return Err(TransactionError::ApplyFailedWithRollback {
                        failed_backend: plan.backend,
                        apply_error: apply_err.to_string(),
                        rollback_summary,
                        rollback_errors,
                    });
                }
            }
        }

        Ok(TransactionReport {
            profile_name: tx_plan.profile_name.clone(),
            reports,
            warnings,
            reboot_required,
        })
    }

    /// Rolls back all registered, available backends in reverse registration order.
    ///
    /// # Errors
    ///
    /// Returns [`TransactionError`] if detecting availability or rolling back a backend fails.
    pub fn rollback_all(
        &self,
        baseline: &BaselineStore,
    ) -> Result<Vec<ApplyReport>, TransactionError> {
        let mut reports = Vec::new();
        for (&kind, backend) in self.backends.iter().rev() {
            let caps = backend.detect()?;
            if !caps.available {
                continue;
            }
            let backend_baseline = baseline.get(kind).cloned().unwrap_or_default();
            reports.push(backend.rollback(&backend_baseline)?);
        }
        Ok(reports)
    }

    fn rollback_subset(
        &self,
        applied: &[BackendKind],
        baseline: &BaselineStore,
    ) -> (String, Vec<String>) {
        if applied.is_empty() {
            return ("no prior backends needed rollback".to_string(), Vec::new());
        }

        let mut rolled_back = Vec::new();
        let mut rollback_errors = Vec::new();

        for &kind in applied.iter().rev() {
            let Some(backend) = self.backends.get(&kind) else {
                rollback_errors.push(format!("{kind}: backend not registered"));
                continue;
            };

            let backend_baseline = baseline.get(kind).cloned().unwrap_or_default();
            match backend.rollback(&backend_baseline) {
                Ok(_) => rolled_back.push(kind.to_string()),
                Err(err) => rollback_errors.push(format!("{kind}: {err}")),
            }
        }

        let summary = if rollback_errors.is_empty() {
            format!("successfully rolled back [{}]", rolled_back.join(", "))
        } else {
            format!(
                "rolled back [{}], with {} error(s)",
                rolled_back.join(", "),
                rollback_errors.len()
            )
        };

        (summary, rollback_errors)
    }
}

/// Expands `settings` with any previously captured baseline keys (still present in `catalog`)
/// omitted from the target profile, assigning them the `"default"` sentinel value.
fn expand_with_managed_defaults(
    settings: &ProfileSettings,
    baseline: &BaselineStore,
    catalog: &Catalog,
) -> ProfileSettings {
    let mut effective = settings.clone();

    for (&backend_kind, backend_baseline) in &baseline.backends {
        let target = effective.entry(backend_kind).or_default();
        for key in backend_baseline.entries.keys() {
            if catalog.get(backend_kind, key).is_some() {
                target
                    .entry(key.clone())
                    .or_insert_with(|| crate::catalog::DEFAULT_VALUE.to_string());
            }
        }
    }

    effective
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::backends::{
        ApplyScope, BackendBaseline, BackendCapabilities, BaselineEntry, ChangeAction,
        DefaultSource, SettingDiff,
    };
    use crate::catalog::{
        BackendCatalog, CatalogEntry, RiskLevel, SUPPORTED_SCHEMA_VERSION, ValueType,
    };
    use crate::policy::PolicyConfig;

    struct MockBackend {
        kind: BackendKind,
        available: bool,
        defaults: BTreeMap<String, String>,
        fail_apply: bool,
        fail_rollback: bool,
        events: Arc<Mutex<Vec<String>>>,
    }

    impl MockBackend {
        fn new(kind: BackendKind, events: Arc<Mutex<Vec<String>>>) -> Self {
            Self {
                kind,
                available: true,
                defaults: BTreeMap::new(),
                fail_apply: false,
                fail_rollback: false,
                events,
            }
        }

        fn with_default(mut self, key: &str, value: &str) -> Self {
            self.defaults.insert(key.to_string(), value.to_string());
            self
        }

        fn failing_apply(mut self) -> Self {
            self.fail_apply = true;
            self
        }

        fn failing_rollback(mut self) -> Self {
            self.fail_rollback = true;
            self
        }

        fn record(&self, event: String) {
            self.events.lock().unwrap().push(event);
        }
    }

    impl Backend for MockBackend {
        fn kind(&self) -> BackendKind {
            self.kind
        }

        fn detect(&self) -> Result<BackendCapabilities, BackendError> {
            Ok(BackendCapabilities {
                available: self.available,
                provider: Some("mock".to_string()),
                supported_features: Vec::new(),
                warning: None,
            })
        }

        fn read_current(&self, keys: &[&str]) -> Result<BTreeMap<String, String>, BackendError> {
            let mut out = BTreeMap::new();
            for &k in keys {
                if let Some(v) = self.defaults.get(k) {
                    out.insert(k.to_string(), v.clone());
                }
            }
            Ok(out)
        }

        fn read_defaults(
            &self,
            keys: &[&str],
        ) -> Result<BTreeMap<String, BaselineEntry>, BackendError> {
            self.record(format!("read_defaults:{}", self.kind));
            let mut out = BTreeMap::new();
            for &k in keys {
                if let Some(v) = self.defaults.get(k) {
                    out.insert(
                        k.to_string(),
                        BaselineEntry {
                            value: v.clone(),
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
            let scope = if self.kind == BackendKind::Kargs {
                ApplyScope::Boot
            } else {
                ApplyScope::RuntimeAndBoot
            };

            for (key, value) in desired {
                let action = if value == "default" {
                    ChangeAction::RestoreDefault
                } else {
                    ChangeAction::Set
                };
                diffs.push(SettingDiff {
                    key: key.clone(),
                    scope,
                    action,
                    current: baseline.entries.get(key).map(|e| e.value.clone()),
                    desired: Some(value.clone()),
                    baseline: baseline.entries.get(key).map(|e| e.value.clone()),
                    reason: None,
                });
            }

            Ok(BackendPlan {
                backend: self.kind,
                requires_reboot: scope.requires_reboot() && !diffs.is_empty(),
                diffs,
                target_dropin: Some(format!("/mock/90-rigprofiled-{}.conf", self.kind)),
            })
        }

        fn apply(&self, plan: &BackendPlan) -> Result<ApplyReport, BackendError> {
            if self.fail_apply {
                self.record(format!("apply_fail:{}", self.kind));
                return Err(BackendError::CommandFailed {
                    command: format!("mock-apply-{}", self.kind),
                    status: Some(1),
                    stderr: "simulated apply failure".to_string(),
                });
            }

            self.record(format!("apply:{}", self.kind));
            Ok(ApplyReport {
                backend: Some(self.kind),
                applied_keys: plan.diffs.iter().map(|d| d.key.clone()).collect(),
                restored_keys: Vec::new(),
                skipped_keys: Vec::new(),
                warnings: Vec::new(),
                reboot_required: plan.requires_reboot,
            })
        }

        fn rollback(&self, _baseline: &BackendBaseline) -> Result<ApplyReport, BackendError> {
            if self.fail_rollback {
                self.record(format!("rollback_fail:{}", self.kind));
                return Err(BackendError::CommandFailed {
                    command: format!("mock-rollback-{}", self.kind),
                    status: Some(1),
                    stderr: "simulated rollback failure".to_string(),
                });
            }

            self.record(format!("rollback:{}", self.kind));
            Ok(ApplyReport {
                backend: Some(self.kind),
                applied_keys: Vec::new(),
                restored_keys: self.defaults.keys().cloned().collect(),
                skipped_keys: Vec::new(),
                warnings: Vec::new(),
                reboot_required: false,
            })
        }
    }

    fn test_catalog() -> Catalog {
        let mut catalog = Catalog::default();

        catalog
            .insert_backend_catalog(BackendCatalog {
                schema_version: SUPPORTED_SCHEMA_VERSION,
                backend: BackendKind::Sysctl,
                entries: vec![
                    CatalogEntry {
                        key: "vm.swappiness".to_string(),
                        category: "memory".to_string(),
                        label: "Swappiness".to_string(),
                        path: None,
                        value_type: ValueType::Int,
                        min: Some(0),
                        max: Some(200),
                        allowed_values: vec![],
                        scope: ApplyScope::RuntimeAndBoot,
                        risk: RiskLevel::Safe,
                        description: String::new(),
                        presets: vec![],
                    },
                    CatalogEntry {
                        key: "vm.max_map_count".to_string(),
                        category: "memory".to_string(),
                        label: "Max Map Count".to_string(),
                        path: None,
                        value_type: ValueType::Int,
                        min: Some(65530),
                        max: Some(2_147_483_647),
                        allowed_values: vec![],
                        scope: ApplyScope::RuntimeAndBoot,
                        risk: RiskLevel::Safe,
                        description: String::new(),
                        presets: vec![],
                    },
                    CatalogEntry {
                        key: "kernel.yama.ptrace_scope".to_string(),
                        category: "hardening".to_string(),
                        label: "Yama ptrace".to_string(),
                        path: None,
                        value_type: ValueType::Int,
                        min: Some(0),
                        max: Some(3),
                        allowed_values: vec![],
                        scope: ApplyScope::RuntimeAndBoot,
                        risk: RiskLevel::Safe,
                        description: String::new(),
                        presets: vec![],
                    },
                ],
            })
            .unwrap();

        catalog
            .insert_backend_catalog(BackendCatalog {
                schema_version: SUPPORTED_SCHEMA_VERSION,
                backend: BackendKind::Kargs,
                entries: vec![CatalogEntry {
                    key: "preempt".to_string(),
                    category: "kernel".to_string(),
                    label: "Preemption".to_string(),
                    path: None,
                    value_type: ValueType::Enum,
                    min: None,
                    max: None,
                    allowed_values: vec!["default".to_string(), "full".to_string()],
                    scope: ApplyScope::Boot,
                    risk: RiskLevel::Tradeoff,
                    description: String::new(),
                    presets: vec![],
                }],
            })
            .unwrap();

        catalog
            .insert_backend_catalog(BackendCatalog {
                schema_version: SUPPORTED_SCHEMA_VERSION,
                backend: BackendKind::Sysfs,
                entries: vec![CatalogEntry {
                    key: "transparent_hugepage.enabled".to_string(),
                    category: "memory".to_string(),
                    label: "THP".to_string(),
                    path: Some("/sys/kernel/mm/transparent_hugepage/enabled".to_string()),
                    value_type: ValueType::Enum,
                    min: None,
                    max: None,
                    allowed_values: vec!["default".to_string(), "madvise".to_string()],
                    scope: ApplyScope::RuntimeAndBoot,
                    risk: RiskLevel::Safe,
                    description: String::new(),
                    presets: vec![],
                }],
            })
            .unwrap();

        catalog
    }

    #[test]
    fn validate_rejects_out_of_range_and_policy_denied_values() {
        let catalog = test_catalog();
        let policy = PolicyEngine::new(PolicyConfig::default());
        let runner = TransactionRunner::new(&catalog, &policy);

        let mut out_of_range = ProfileSettings::new();
        out_of_range
            .entry(BackendKind::Sysctl)
            .or_default()
            .insert("vm.swappiness".to_string(), "999".to_string());

        let err = runner.validate(&out_of_range).unwrap_err();
        assert!(matches!(err, TransactionError::Catalog { .. }));

        let mut denied = ProfileSettings::new();
        denied
            .entry(BackendKind::Sysctl)
            .or_default()
            .insert("kernel.yama.ptrace_scope".to_string(), "0".to_string());

        let err = runner.validate(&denied).unwrap_err();
        assert!(matches!(
            err,
            TransactionError::Policy(PolicyError::Denied { .. })
        ));
    }

    #[test]
    fn ensure_baseline_captures_missing_keys_without_overwriting_existing() {
        let catalog = test_catalog();
        let policy = PolicyEngine::default();
        let events = Arc::new(Mutex::new(Vec::new()));

        let mut runner = TransactionRunner::new(&catalog, &policy);
        runner.register_backend(Box::new(
            MockBackend::new(BackendKind::Sysctl, Arc::clone(&events))
                .with_default("vm.swappiness", "60")
                .with_default("vm.max_map_count", "65530"),
        ));

        let mut baseline = BaselineStore::default();
        baseline.entry_mut(BackendKind::Sysctl).entries.insert(
            "vm.swappiness".to_string(),
            BaselineEntry {
                value: "10".to_string(),
                source: DefaultSource::DistroDropIn,
                origin_path: Some("/usr/lib/sysctl.d/50-distro.conf".to_string()),
            },
        );

        let mut settings = ProfileSettings::new();
        let sysctl = settings.entry(BackendKind::Sysctl).or_default();
        sysctl.insert("vm.swappiness".to_string(), "150".to_string());
        sysctl.insert("vm.max_map_count".to_string(), "1048576".to_string());

        runner
            .ensure_baseline(&settings, &mut baseline, Some("6.12.0-test"))
            .unwrap();

        let stored = baseline.get(BackendKind::Sysctl).unwrap();
        assert_eq!(stored.kernel_release.as_deref(), Some("6.12.0-test"));
        assert_eq!(stored.entries["vm.swappiness"].value, "10");
        assert_eq!(
            stored.entries["vm.swappiness"].source,
            DefaultSource::DistroDropIn
        );
        assert_eq!(stored.entries["vm.max_map_count"].value, "65530");
    }

    #[test]
    fn apply_rolls_back_previous_backends_in_lifo_order_on_failure() {
        let catalog = test_catalog();
        let policy = PolicyEngine::default();
        let events = Arc::new(Mutex::new(Vec::new()));

        let mut runner = TransactionRunner::new(&catalog, &policy);
        runner.register_backend(Box::new(
            MockBackend::new(BackendKind::Sysctl, Arc::clone(&events))
                .with_default("vm.swappiness", "60"),
        ));
        runner.register_backend(Box::new(
            MockBackend::new(BackendKind::Kargs, Arc::clone(&events))
                .with_default("preempt", "default"),
        ));
        runner.register_backend(Box::new(
            MockBackend::new(BackendKind::Sysfs, Arc::clone(&events))
                .with_default("transparent_hugepage.enabled", "always")
                .failing_apply(),
        ));

        let mut settings = ProfileSettings::new();
        settings
            .entry(BackendKind::Sysctl)
            .or_default()
            .insert("vm.swappiness".to_string(), "150".to_string());
        settings
            .entry(BackendKind::Kargs)
            .or_default()
            .insert("preempt".to_string(), "full".to_string());
        settings.entry(BackendKind::Sysfs).or_default().insert(
            "transparent_hugepage.enabled".to_string(),
            "madvise".to_string(),
        );

        let mut baseline = BaselineStore::default();
        let plan = runner
            .plan("gaming-latency", &settings, &mut baseline, Some("6.12.0"))
            .unwrap();
        assert!(plan.requires_reboot);

        events.lock().unwrap().clear();

        let err = runner.apply(&plan, &baseline).unwrap_err();
        match err {
            TransactionError::ApplyFailedWithRollback {
                failed_backend,
                rollback_errors,
                ..
            } => {
                assert_eq!(failed_backend, BackendKind::Sysfs);
                assert_eq!(rollback_errors, [] as [String; 0]);
            }
            other => panic!("unexpected error variant: {other:?}"),
        }

        let log = events.lock().unwrap().clone();
        assert_eq!(
            log,
            vec![
                "apply:sysctl",
                "apply:kargs",
                "apply_fail:sysfs",
                "rollback:kargs",
                "rollback:sysctl",
            ]
        );
    }

    #[test]
    fn apply_collects_rollback_errors_without_stopping_remaining_rollbacks() {
        let catalog = test_catalog();
        let policy = PolicyEngine::default();
        let events = Arc::new(Mutex::new(Vec::new()));

        let mut runner = TransactionRunner::new(&catalog, &policy);
        runner.register_backend(Box::new(
            MockBackend::new(BackendKind::Sysctl, Arc::clone(&events))
                .with_default("vm.swappiness", "60"),
        ));
        runner.register_backend(Box::new(
            MockBackend::new(BackendKind::Kargs, Arc::clone(&events))
                .with_default("preempt", "default")
                .failing_rollback(),
        ));
        runner.register_backend(Box::new(
            MockBackend::new(BackendKind::Sysfs, Arc::clone(&events))
                .with_default("transparent_hugepage.enabled", "always")
                .failing_apply(),
        ));

        let mut settings = ProfileSettings::new();
        settings
            .entry(BackendKind::Sysctl)
            .or_default()
            .insert("vm.swappiness".to_string(), "150".to_string());
        settings
            .entry(BackendKind::Kargs)
            .or_default()
            .insert("preempt".to_string(), "full".to_string());
        settings.entry(BackendKind::Sysfs).or_default().insert(
            "transparent_hugepage.enabled".to_string(),
            "madvise".to_string(),
        );

        let mut baseline = BaselineStore::default();
        let plan = runner
            .plan("gaming-latency", &settings, &mut baseline, Some("6.12.0"))
            .unwrap();
        events.lock().unwrap().clear();

        let err = runner.apply(&plan, &baseline).unwrap_err();
        match err {
            TransactionError::ApplyFailedWithRollback {
                failed_backend,
                rollback_errors,
                ..
            } => {
                assert_eq!(failed_backend, BackendKind::Sysfs);
                assert_eq!(rollback_errors.len(), 1);
                assert!(rollback_errors[0].contains("kargs"));
            }
            other => panic!("unexpected error variant: {other:?}"),
        }

        let log = events.lock().unwrap().clone();
        assert_eq!(
            log,
            vec![
                "apply:sysctl",
                "apply:kargs",
                "apply_fail:sysfs",
                "rollback_fail:kargs",
                "rollback:sysctl",
            ]
        );
    }

    #[test]
    fn plan_restores_previously_managed_keys_omitted_from_new_profile() {
        let catalog = test_catalog();
        let policy = PolicyEngine::default();
        let events = Arc::new(Mutex::new(Vec::new()));

        let mut runner = TransactionRunner::new(&catalog, &policy);
        runner.register_backend(Box::new(
            MockBackend::new(BackendKind::Sysctl, Arc::clone(&events))
                .with_default("vm.swappiness", "60"),
        ));
        runner.register_backend(Box::new(
            MockBackend::new(BackendKind::Kargs, Arc::clone(&events))
                .with_default("preempt", "default"),
        ));

        // 1. První profil nastaví sysctl i kargs
        let mut gaming = ProfileSettings::new();
        gaming
            .entry(BackendKind::Sysctl)
            .or_default()
            .insert("vm.swappiness".to_string(), "150".to_string());
        gaming
            .entry(BackendKind::Kargs)
            .or_default()
            .insert("preempt".to_string(), "full".to_string());

        let mut baseline = BaselineStore::default();
        let first_plan = runner
            .plan("gaming", &gaming, &mut baseline, Some("6.12.0"))
            .unwrap();
        assert_eq!(first_plan.plans.len(), 2);

        // 2. Druhý profil obsahuje jen sysctl -> kargs se musí automaticky vrátit na default
        let mut hardening = ProfileSettings::new();
        hardening
            .entry(BackendKind::Sysctl)
            .or_default()
            .insert("vm.swappiness".to_string(), "10".to_string());

        let second_plan = runner
            .plan("hardening", &hardening, &mut baseline, Some("6.12.0"))
            .unwrap();

        let kargs_plan = second_plan
            .plans
            .iter()
            .find(|p| p.backend == BackendKind::Kargs)
            .expect("kargs plan must be included to restore omitted key");
        let preempt_diff = kargs_plan
            .diffs
            .iter()
            .find(|d| d.key == "preempt")
            .expect("preempt diff must exist");
        assert_eq!(preempt_diff.desired.as_deref(), Some("default"));
    }
}
