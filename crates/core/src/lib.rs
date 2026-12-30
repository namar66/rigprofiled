//! Core library for `rigprofiled`: declarative catalogs, safety policy,
//! baseline snapshot management, profiles, and transactional backends.

/// System configuration backends and shared backend traits.
pub mod backends;
/// Persistent baseline snapshot storage for rollback and drift detection.
pub mod baseline;
/// Declarative parameter catalog loading and validation.
pub mod catalog;
pub(crate) mod fs_util;
/// Safety policy engine and hard deny-list enforcement.
pub mod policy;
/// TOML profile schema, loading, and merging helpers.
pub mod profile;
/// Transactional validation, planning, apply, and LIFO rollback runner.
pub mod transaction;

pub use backends::kargs::{KargsBackend, KargsPaths};
pub use backends::limits::{LimitsBackend, LimitsPaths};
pub use backends::network_resolver::{NetworkResolverBackend, ResolverPaths};
pub use backends::sysctl::{SysctlBackend, SysctlPaths};
pub use backends::sysfs::{SysfsBackend, SysfsPaths};
pub use backends::{
    ApplyReport, ApplyScope, Backend, BackendBaseline, BackendCapabilities, BackendError,
    BackendKind, BackendPlan, BaselineEntry, ChangeAction, DefaultSource, SettingDiff,
};
pub use baseline::{
    BASELINE_SCHEMA_VERSION, BaselineError, BaselineStore, DEFAULT_BASELINE_PATH,
    read_kernel_release,
};
pub use catalog::{
    BackendCatalog, Catalog, CatalogEntry, CatalogError, CatalogPreset, DEFAULT_VALUE, RiskLevel,
    SUPPORTED_SCHEMA_VERSION, ValueType,
};
pub use policy::{
    DEFAULT_DENY_RULES, DenyMatcher, DenyRule, PolicyConfig, PolicyEngine, PolicyError,
    PolicyVerdict,
};
pub use profile::{
    PROFILE_SCHEMA_VERSION, Profile, ProfileError, SYSTEM_PROFILES_DIR, USER_PROFILES_DIR,
    load_profiles_merged,
};
pub use transaction::{
    ProfileSettings, TransactionError, TransactionPlan, TransactionReport, TransactionRunner,
};

/// Builds a `TransactionRunner` pre-registered with the default MVP backends.
///
/// `SysfsBackend` automatically extracts its `key -> /sys/...` mappings from `catalog`.
#[must_use]
pub fn build_default_runner<'a>(
    catalog: &'a Catalog,
    policy: &'a PolicyEngine<'a>,
) -> TransactionRunner<'a> {
    let mut runner = TransactionRunner::new(catalog, policy);
    runner.register_backend(Box::new(SysctlBackend::new()));
    runner.register_backend(Box::new(KargsBackend::new()));
    runner.register_backend(Box::new(SysfsBackend::from_catalog(catalog)));
    runner.register_backend(Box::new(LimitsBackend::new()));
    runner.register_backend(Box::new(NetworkResolverBackend::new()));
    runner
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_default_runner_compiles_and_validates_empty_settings() {
        let catalog = Catalog::default();
        let policy = PolicyEngine::default();
        let runner = build_default_runner(&catalog, &policy);

        let settings = ProfileSettings::new();
        let warnings = runner.validate(&settings).unwrap();
        assert_eq!(warnings, [] as [String; 0]);
    }
}
