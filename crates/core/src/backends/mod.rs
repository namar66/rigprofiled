/// Kernel command-line arguments backend (`rpm-ostree` / `grubby`).
pub mod kargs;
/// User session resource limits backend (`pam_limits`).
pub mod limits;
/// Intent-based DNS resolver backend (`systemd-resolved`).
pub mod network_resolver;
/// Kernel runtime and persistent parameters backend (`systemd-sysctl`).
pub mod sysctl;
/// Sysfs parameter backend managed via `systemd-tmpfiles`.
pub mod sysfs;

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use thiserror::Error;

/// Identifier of a configuration backend in `rigprofiled`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    /// Kernel parameters managed through `sysctl.d` and `/proc/sys`.
    Sysctl,
    /// Kernel command-line arguments managed through `rpm-ostree` or `grubby`.
    Kargs,
    /// Attributes under `/sys/` persisted through `tmpfiles.d`.
    Sysfs,
    /// User resource limits managed through `limits.d` (`pam_limits`).
    Limits,
    /// DNS resolver settings managed through `systemd-resolved`.
    NetworkResolver,
}

impl fmt::Display for BackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Sysctl => "sysctl",
            Self::Kargs => "kargs",
            Self::Sysfs => "sysfs",
            Self::Limits => "limits",
            Self::NetworkResolver => "network_resolver",
        };
        f.write_str(s)
    }
}

/// Describes when and how a parameter change takes effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyScope {
    /// Takes effect immediately at runtime without a reboot.
    Runtime,
    /// Takes effect only for newly started sessions or processes (e.g. `pam_limits`).
    Session,
    /// Requires a system reboot (e.g. kernel command-line arguments).
    Boot,
    /// Persisted as a drop-in configuration and applied immediately at runtime.
    RuntimeAndBoot,
}

impl ApplyScope {
    /// Returns `true` if changes with this scope require a system reboot.
    #[must_use]
    pub const fn requires_reboot(self) -> bool {
        matches!(self, Self::Boot)
    }
}

/// Capabilities reported by a backend during [`Backend::detect`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BackendCapabilities {
    /// Whether this backend is available and usable on the current system.
    pub available: bool,
    /// Detected implementation name (e.g. `"systemd-resolved"`, `"grubby"`, `"rpm-ostree"`).
    pub provider: Option<String>,
    /// Optional list of specific features or keys supported by the provider.
    pub supported_features: Vec<String>,
    /// Optional informational note or warning (e.g. conflicting drop-in detected).
    pub warning: Option<String>,
}

/// Origin of a captured default value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultSource {
    /// Built-in kernel default read from `/proc/sys` or `/sys`.
    KernelBuiltin,
    /// Distribution-provided setting from `/usr/lib/*.d/`.
    DistroDropIn,
    /// Administrator override from another file in `/etc/*.d/`.
    SystemCustomDropIn,
    /// Captured from bootloader or service state prior to the first change.
    CapturedSnapshot,
}

/// Stored baseline value for a single setting key in `baseline.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineEntry {
    /// Original value captured before `rigprofiled` modified the key.
    pub value: String,
    /// Source from which `value` was discovered.
    pub source: DefaultSource,
    /// Optional path to the drop-in file that originally defined the value.
    pub origin_path: Option<String>,
}

/// Snapshot of captured default values for a single backend.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BackendBaseline {
    /// Backend identifier associated with this snapshot, if known.
    pub backend: Option<BackendKind>,
    /// Kernel release (`uname -r`) when the snapshot was captured.
    pub kernel_release: Option<String>,
    /// Map of setting key to captured baseline entry.
    pub entries: BTreeMap<String, BaselineEntry>,
}

/// Planned action for a single setting key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeAction {
    /// Set the key to a new value in the managed drop-in.
    Set,
    /// Restore the key to its distribution default (remove from drop-in / restore baseline).
    RestoreDefault,
    /// Current system value already matches the desired value.
    Unchanged,
    /// Key does not exist on the running kernel or distribution.
    SkippedMissingKey,
    /// Active provider (e.g. DNS resolver) does not support this feature.
    SkippedUnsupported,
    /// Skipped due to a detected conflict with an external tool.
    SkippedExternalConflict,
    /// Blocked by the policy engine's deny-list.
    BlockedByPolicy,
}

/// Single entry in a transactional diff (suitable for CLI and `--json` output).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingDiff {
    /// Logical setting key.
    pub key: String,
    /// Scope describing when the change takes effect.
    pub scope: ApplyScope,
    /// Planned action for the key.
    pub action: ChangeAction,
    /// Currently active value on the system, if readable.
    pub current: Option<String>,
    /// Target value requested by the profile, if applicable.
    pub desired: Option<String>,
    /// Captured baseline value, if available.
    pub baseline: Option<String>,
    /// Optional explanation when skipped, blocked, or restored.
    pub reason: Option<String>,
}

/// Complete change plan for a single backend.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackendPlan {
    /// Backend that produced this plan.
    pub backend: BackendKind,
    /// Individual setting diffs in deterministic order.
    pub diffs: Vec<SettingDiff>,
    /// Whether applying this plan requires a system reboot.
    pub requires_reboot: bool,
    /// Path to the managed drop-in file, if the backend uses one.
    pub target_dropin: Option<String>,
}

impl BackendPlan {
    /// Returns `true` if at least one diff will modify the system.
    #[must_use]
    pub fn has_changes(&self) -> bool {
        self.diffs
            .iter()
            .any(|d| matches!(d.action, ChangeAction::Set | ChangeAction::RestoreDefault))
    }
}

/// Result of applying or rolling back a single backend.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApplyReport {
    /// Backend that produced this report, if applicable.
    pub backend: Option<BackendKind>,
    /// Keys written or updated during the operation.
    pub applied_keys: Vec<String>,
    /// Keys restored to their default or baseline values.
    pub restored_keys: Vec<String>,
    /// Keys skipped because they were missing or unsupported.
    pub skipped_keys: Vec<String>,
    /// Non-fatal warnings encountered during execution.
    pub warnings: Vec<String>,
    /// Whether a system reboot is required for all changes to take effect.
    pub reboot_required: bool,
}

/// Errors returned by backend implementations.
#[derive(Debug, Error)]
pub enum BackendError {
    /// The backend or its underlying system tool is unavailable.
    #[error("backend {backend} is not available: {reason}")]
    Unavailable {
        /// Affected backend identifier.
        backend: BackendKind,
        /// Human-readable reason for unavailability.
        reason: String,
    },

    /// An external system command exited with a non-zero status.
    #[error("command `{command}` failed with status {status:?}: {stderr}")]
    CommandFailed {
        /// Executed command line.
        command: String,
        /// Process exit code, if terminated normally.
        status: Option<i32>,
        /// Captured standard error output.
        stderr: String,
    },

    /// A filesystem I/O operation failed.
    #[error("I/O error on `{path}`: {source}")]
    Io {
        /// Path involved in the failed operation.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// A change was rejected by policy enforcement.
    #[error("policy rejected key `{key}` with value `{value}`: {reason}")]
    PolicyDenied {
        /// Setting key that was rejected.
        key: String,
        /// Requested value that was rejected.
        value: String,
        /// Reason the policy denied the change.
        reason: String,
    },

    /// A configuration file or command output could not be parsed.
    #[error("failed to parse output for {backend}: {message}")]
    Parse {
        /// Backend that failed to parse input.
        backend: BackendKind,
        /// Human-readable parse error description.
        message: String,
    },
}

/// Common interface implemented by all `rigprofiled` backends.
pub trait Backend: Send + Sync {
    /// Returns the identifier of this backend.
    fn kind(&self) -> BackendKind;

    /// Detects whether this backend and its backing system tool are available.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] if probing the system fails unexpectedly.
    fn detect(&self) -> Result<BackendCapabilities, BackendError>;

    /// Reads the currently active values for the requested keys from the system.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] if reading system state fails.
    fn read_current(&self, keys: &[&str]) -> Result<BTreeMap<String, String>, BackendError>;

    /// Discovers default values for `keys`, ignoring `rigprofiled`'s own drop-in file.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] if reading defaults or configuration files fails.
    fn read_defaults(&self, keys: &[&str])
    -> Result<BTreeMap<String, BaselineEntry>, BackendError>;

    /// Computes a diff between the current system state and `desired`.
    ///
    /// Keys set to `"default"` are translated to [`ChangeAction::RestoreDefault`].
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] if inspecting current state or existing drop-ins fails.
    fn plan(
        &self,
        desired: &BTreeMap<String, String>,
        baseline: &BackendBaseline,
    ) -> Result<BackendPlan, BackendError>;

    /// Applies a previously computed and validated plan to the system.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] if writing drop-ins or invoking system tools fails.
    fn apply(&self, plan: &BackendPlan) -> Result<ApplyReport, BackendError>;

    /// Removes managed drop-ins and restores original values from `baseline`.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] if removing drop-ins or restoring values fails.
    fn rollback(&self, baseline: &BackendBaseline) -> Result<ApplyReport, BackendError>;
}
