pub mod kargs;
pub mod limits;
pub mod network_resolver;
pub mod sysctl;
pub mod sysfs;

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use thiserror::Error;

/// Identifikátor backendu v systému rigprofiled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    Sysctl,
    Kargs,
    Sysfs,
    Limits,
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

/// Kdy a jak se změna parametru projeví.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyScope {
    /// Projeví se okamžitě za běhu (bez restartu).
    Runtime,
    /// Projeví se až pro nově spuštěné relace / procesy (např. `pam_limits`).
    Session,
    /// Vyžaduje restart systému (např. kernel cmdline).
    Boot,
    /// Zapisuje se jako perzistentní drop-in a zároveň se aplikuje ihned.
    RuntimeAndBoot,
}

impl ApplyScope {
    #[must_use]
    pub const fn requires_reboot(self) -> bool {
        matches!(self, Self::Boot)
    }
}

/// Schopnosti backendu zjištěné při `detect()`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BackendCapabilities {
    /// Zda je backend na tomto systému dostupný a použitelný.
    pub available: bool,
    /// Detekovaná implementace (např. "systemd-resolved", "grubby", "rpm-ostree").
    pub provider: Option<String>,
    /// Volitelný seznam konkrétních funkcí/klíčů, které provider podporuje.
    pub supported_features: Vec<String>,
    /// Poznámka nebo varování (např. detekovaný jiný drop-in v cílovém adresáři).
    pub warning: Option<String>,
}

/// Původ zjištěné výchozí hodnoty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultSource {
    /// Hodnota přímo zkompilovaná v jádře (čtena z /proc/sys nebo /sys).
    KernelBuiltin,
    /// Nastaveno distribucí v /usr/lib/*.d/.
    DistroDropIn,
    /// Přepsáno jiným uživatelským souborem v /etc/*.d/.
    SystemCustomDropIn,
    /// Zjištěno ze stavu bootloaderu nebo služby před první změnou.
    CapturedSnapshot,
}

/// Záznam o výchozí hodnotě jednoho klíče v `baseline.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub value: String,
    pub source: DefaultSource,
    /// Volitelný původní soubor, pokud byl klíč přepsán v drop-inu.
    pub origin_path: Option<String>,
}

/// Snapshot výchozích hodnot pro jeden backend.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BackendBaseline {
    pub backend: Option<BackendKind>,
    /// Verze jádra v době pořízení snapshotu (uname -r).
    pub kernel_release: Option<String>,
    /// Mapa: název klíče -> výchozí hodnota před zásahem rigprofiled.
    pub entries: BTreeMap<String, BaselineEntry>,
}

/// Výsledek plánování pro jeden konkrétní klíč.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeAction {
    /// Klíč bude nastaven na novou hodnotu v našem drop-inu.
    Set,
    /// Klíč se vrací na výchozí hodnotu distribuce (odebrání z drop-inu / obnova baseline).
    RestoreDefault,
    /// Aktuální hodnota už odpovídá požadovanému stavu.
    Unchanged,
    /// Klíč na tomto jádře nebo distribuci neexistuje.
    SkippedMissingKey,
    /// Aktivní provider (např. DNS resolver) tuto funkci nepodporuje.
    SkippedUnsupported,
    /// Přeskočeno kvůli varování/konfliktu s externím nástrojem.
    SkippedExternalConflict,
    /// Zablokováno bezpečnostním deny-listem v policy validátoru.
    BlockedByPolicy,
}

/// Jeden řádek transakčního diffu (vhodný pro CLI i `--json` výstup do GUI).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingDiff {
    pub key: String,
    pub scope: ApplyScope,
    pub action: ChangeAction,
    pub current: Option<String>,
    pub desired: Option<String>,
    pub baseline: Option<String>,
    pub reason: Option<String>,
}

/// Kompletní plán změn pro jeden backend.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackendPlan {
    pub backend: BackendKind,
    pub diffs: Vec<SettingDiff>,
    pub requires_reboot: bool,
    /// Cesta ke spravovanému drop-in souboru (pokud backend drop-in používá).
    pub target_dropin: Option<String>,
}

impl BackendPlan {
    #[must_use]
    pub fn has_changes(&self) -> bool {
        self.diffs
            .iter()
            .any(|d| matches!(d.action, ChangeAction::Set | ChangeAction::RestoreDefault))
    }
}

/// Výsledek aplikace nebo rollbacku jednoho backendu.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApplyReport {
    pub backend: Option<BackendKind>,
    pub applied_keys: Vec<String>,
    pub restored_keys: Vec<String>,
    pub skipped_keys: Vec<String>,
    pub warnings: Vec<String>,
    pub reboot_required: bool,
}

/// Chybové stavy backend vrstvy.
#[derive(Debug, Error)]
pub enum BackendError {
    #[error("backend {backend} is not available: {reason}")]
    Unavailable {
        backend: BackendKind,
        reason: String,
    },

    #[error("command `{command}` failed with status {status:?}: {stderr}")]
    CommandFailed {
        command: String,
        status: Option<i32>,
        stderr: String,
    },

    #[error("I/O error on `{path}`: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("policy rejected key `{key}` with value `{value}`: {reason}")]
    PolicyDenied {
        key: String,
        value: String,
        reason: String,
    },

    #[error("failed to parse output for {backend}: {message}")]
    Parse {
        backend: BackendKind,
        message: String,
    },
}

/// Společné rozhraní pro všechny backendy rigprofiled.
pub trait Backend: Send + Sync {
    /// Identifikátor backendu.
    fn kind(&self) -> BackendKind;

    /// Zjistí dostupnost backendu a konkrétního systémového nástroje.
    fn detect(&self) -> Result<BackendCapabilities, BackendError>;

    /// Přečte aktuální hodnoty požadovaných klíčů ze systému.
    fn read_current(&self, keys: &[&str]) -> Result<BTreeMap<String, String>, BackendError>;

    /// Zjistí výchozí hodnoty (bez započítání vlastního `90-rigprofiled` drop-inu).
    fn read_defaults(&self, keys: &[&str])
    -> Result<BTreeMap<String, BaselineEntry>, BackendError>;

    /// Vygeneruje diff mezi aktuálním stavem a požadovanou mapou klíčů.
    ///
    /// Klíč nastavený na `"default"` (nebo chybějící v `desired` oproti baseline)
    /// se převede na `ChangeAction::RestoreDefault`.
    fn plan(
        &self,
        desired: &BTreeMap<String, String>,
        baseline: &BackendBaseline,
    ) -> Result<BackendPlan, BackendError>;

    /// Aplikuje dříve vygenerovaný a zvalidovaný plán.
    fn apply(&self, plan: &BackendPlan) -> Result<ApplyReport, BackendError>;

    /// Odstraní vlastní drop-iny a obnoví původní runtime hodnoty z `baseline`.
    fn rollback(&self, baseline: &BackendBaseline) -> Result<ApplyReport, BackendError>;
}
