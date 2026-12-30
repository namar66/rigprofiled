//! `rigprofilectl` CLI for managing `rigprofiled` system profiles.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use fs4::fs_std::FileExt;
use rigprofiled_core::{
    ApplyReport, BackendKind, BaselineStore, Catalog, ChangeAction, DEFAULT_BASELINE_PATH,
    PolicyConfig, PolicyEngine, Profile, ProfileSettings, RiskLevel, SYSTEM_PROFILES_DIR,
    TransactionPlan, USER_PROFILES_DIR, build_default_runner, load_profiles_merged,
    read_kernel_release,
};
use serde::Serialize;

const DEFAULT_CATALOG_DIR: &str = "/usr/share/rigprofiled/catalog";
const DEFAULT_LOCK_PATH: &str = "/run/rigprofiled.lock";

#[derive(Debug, Parser)]
#[command(
    name = "rigprofilectl",
    version,
    about = "Safe, declarative profile manager for Linux desktop and gaming tuning"
)]
struct Cli {
    /// Output in machine-readable JSON format (suitable for GUIs and scripts).
    #[arg(long, global = true)]
    json: bool,

    /// Directory containing TOML parameter catalogs.
    #[arg(long, global = true, default_value = DEFAULT_CATALOG_DIR)]
    catalog_dir: PathBuf,

    /// Directory containing system (built-in) profiles.
    #[arg(long, global = true, default_value = SYSTEM_PROFILES_DIR)]
    profiles_dir: PathBuf,

    /// Directory containing user profiles (overrides system profiles with the same name).
    #[arg(long, global = true, default_value = USER_PROFILES_DIR)]
    user_profiles_dir: PathBuf,

    /// Path to the `baseline.json` file.
    #[arg(long, global = true, default_value = DEFAULT_BASELINE_PATH)]
    baseline_path: PathBuf,

    /// Path to the flock lock file preventing concurrent runs.
    #[arg(long, global = true, default_value = DEFAULT_LOCK_PATH)]
    lock_path: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// List available profiles.
    List,

    /// Show baseline snapshot status and available profiles.
    Status,

    /// Dry-run: validate a profile and display planned changes without modifying the system.
    Plan {
        /// Profile name (e.g. `gaming-balanced`, `desktop-hardening`).
        profile: String,

        /// Also display unchanged keys (`=`).
        #[arg(long)]
        show_unchanged: bool,
    },

    /// Apply the selected profile with transactional LIFO rollback on error.
    Apply {
        /// Profile name.
        profile: String,

        /// Override profile restrictions and allow deny-list overrides (use with caution).
        #[arg(long)]
        allow_unsafe_overrides: bool,
    },

    /// Revert changes using the stored `baseline.json`.
    Rollback,

    /// Remove all `90-rigprofiled` drop-ins and restore distribution defaults.
    Reset,
}

#[derive(Debug, Serialize)]
struct ProfileSummary {
    name: String,
    description: String,
    max_risk: RiskLevel,
    allow_unsafe_overrides: bool,
    backends: Vec<BackendKind>,
}

#[derive(Debug, Serialize)]
struct StatusOutput {
    kernel_release: Option<String>,
    baseline_path: String,
    baseline_exists: bool,
    baseline_backends: BTreeMap<BackendKind, usize>,
    available_profiles: usize,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();

    match &cli.command {
        Commands::List => cmd_list(&cli),
        Commands::Status => cmd_status(&cli),
        Commands::Plan {
            profile,
            show_unchanged,
        } => cmd_plan(&cli, profile, *show_unchanged),
        Commands::Apply {
            profile,
            allow_unsafe_overrides,
        } => cmd_apply(&cli, profile, *allow_unsafe_overrides),
        Commands::Rollback => cmd_rollback(&cli, "rollback"),
        Commands::Reset => cmd_rollback(&cli, "reset"),
    }
}

fn cmd_list(cli: &Cli) -> Result<()> {
    let profiles = load_profiles_merged(&cli.profiles_dir, &cli.user_profiles_dir)
        .context("failed to load profiles")?;

    let summaries: Vec<ProfileSummary> = profiles
        .values()
        .map(|p| ProfileSummary {
            name: p.name.clone(),
            description: p.description.clone(),
            max_risk: p.max_risk,
            allow_unsafe_overrides: p.allow_unsafe_overrides,
            backends: p.settings.keys().copied().collect(),
        })
        .collect();

    if cli.json {
        print_json(&summaries)?;
        return Ok(());
    }

    if summaries.is_empty() {
        println!("No profiles found.");
        return Ok(());
    }

    for p in summaries {
        let backends = p
            .backends
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        println!("{} [risk: {:?}] ({backends})", p.name, p.max_risk);
        if !p.description.is_empty() {
            println!(" {}", p.description);
        }
    }

    Ok(())
}

fn cmd_status(cli: &Cli) -> Result<()> {
    let baseline = BaselineStore::load_or_default(&cli.baseline_path)
        .context("failed to read baseline.json")?;
    let profiles =
        load_profiles_merged(&cli.profiles_dir, &cli.user_profiles_dir).unwrap_or_default();

    let baseline_backends = baseline
        .backends
        .iter()
        .map(|(&kind, data)| (kind, data.entries.len()))
        .collect();

    let status = StatusOutput {
        kernel_release: read_kernel_release(),
        baseline_path: cli.baseline_path.display().to_string(),
        baseline_exists: cli.baseline_path.exists(),
        baseline_backends,
        available_profiles: profiles.len(),
    };

    if cli.json {
        print_json(&status)?;
        return Ok(());
    }

    println!(
        "Kernel: {}",
        status.kernel_release.as_deref().unwrap_or("unknown")
    );
    println!(
        "Baseline: {} ({})",
        status.baseline_path,
        if status.baseline_exists {
            "present"
        } else {
            "not created yet"
        }
    );
    if !status.baseline_backends.is_empty() {
        for (kind, count) in &status.baseline_backends {
            println!(" - {kind}: {count} captured key(s)");
        }
    }
    println!("Profiles: {} available", status.available_profiles);

    Ok(())
}

fn cmd_plan(cli: &Cli, profile_name: &str, show_unchanged: bool) -> Result<()> {
    let catalog = load_catalog(&cli.catalog_dir)?;
    let profile = load_single_profile(cli, profile_name)?;
    let policy = PolicyEngine::new(profile.policy_config());
    let runner = build_default_runner(&catalog, &policy);

    let mut baseline = BaselineStore::load_or_default(&cli.baseline_path)
        .context("failed to load baseline.json")?;
    let kernel_release = read_kernel_release();

    let tx_plan = runner
        .plan(
            &profile.name,
            &profile.settings,
            &mut baseline,
            kernel_release.as_deref(),
        )
        .context("failed to build transaction plan")?;

    if cli.json {
        print_json(&tx_plan)?;
        return Ok(());
    }

    print_plan_human(&tx_plan, show_unchanged);
    Ok(())
}

fn cmd_apply(cli: &Cli, profile_name: &str, force_unsafe: bool) -> Result<()> {
    let _lock = acquire_lock(&cli.lock_path)?;

    let catalog = load_catalog(&cli.catalog_dir)?;
    let profile = load_single_profile(cli, profile_name)?;
    let mut policy_cfg = profile.policy_config();
    if force_unsafe {
        policy_cfg.allow_unsafe_overrides = true;
    }
    let policy = PolicyEngine::new(policy_cfg);
    let runner = build_default_runner(&catalog, &policy);

    let mut baseline = BaselineStore::load_or_default(&cli.baseline_path)
        .context("failed to load baseline.json")?;
    let kernel_release = read_kernel_release();

    let tx_plan = runner
        .plan(
            &profile.name,
            &profile.settings,
            &mut baseline,
            kernel_release.as_deref(),
        )
        .context("failed to build transaction plan")?;

    if !tx_plan.has_changes() {
        if cli.json {
            print_json(&tx_plan)?;
        } else {
            println!(
                "Profile '{}' is already active (no changes needed).",
                profile.name
            );
        }
        return Ok(());
    }

    // Persist the updated baseline before writing any changes to the system.
    baseline
        .save_atomic(&cli.baseline_path)
        .context("failed to save baseline.json before apply")?;

    let report = runner
        .apply(&tx_plan, &baseline)
        .context("failed to apply profile")?;

    if cli.json {
        print_json(&report)?;
        return Ok(());
    }

    println!("Applied profile '{}'.", report.profile_name);
    for backend_report in &report.reports {
        if let Some(kind) = backend_report.backend {
            println!(
                " {kind}: {} set, {} restored, {} skipped",
                backend_report.applied_keys.len(),
                backend_report.restored_keys.len(),
                backend_report.skipped_keys.len()
            );
        }
    }
    for warn in &report.warnings {
        eprintln!("warning: {warn}");
    }
    if report.reboot_required {
        println!("Note: A system reboot is required for boot-scoped changes to take effect.");
    }

    Ok(())
}

fn cmd_rollback(cli: &Cli, action_label: &str) -> Result<()> {
    let _lock = acquire_lock(&cli.lock_path)?;

    let catalog = load_catalog(&cli.catalog_dir)?;
    let policy = PolicyEngine::new(PolicyConfig::default());
    let runner = build_default_runner(&catalog, &policy);

    let baseline = BaselineStore::load_or_default(&cli.baseline_path)
        .context("failed to load baseline.json")?;

    let reports: Vec<ApplyReport> = runner
        .rollback_all(&baseline)
        .with_context(|| format!("{action_label} failed"))?;

    if cli.json {
        print_json(&reports)?;
        return Ok(());
    }

    println!("Completed {action_label}.");
    let mut reboot_required = false;
    for r in &reports {
        reboot_required |= r.reboot_required;
        if let Some(kind) = r.backend {
            println!(" {kind}: {} key(s) restored", r.restored_keys.len());
        }
        for warn in &r.warnings {
            eprintln!("warning: {warn}");
        }
    }
    if reboot_required {
        println!("Note: A system reboot is required for boot-scoped changes to take effect.");
    }

    Ok(())
}

fn load_catalog(dir: &Path) -> Result<Catalog> {
    Catalog::load_from_dir(dir)
        .with_context(|| format!("failed to load catalog from `{}`", dir.display()))
}

fn load_single_profile(cli: &Cli, name: &str) -> Result<Profile> {
    if name == "distro-default" {
        return Ok(Profile {
            schema_version: rigprofiled_core::PROFILE_SCHEMA_VERSION,
            name: "distro-default".to_string(),
            description: "Virtual profile restoring distribution defaults.".to_string(),
            max_risk: RiskLevel::Safe,
            allow_unsafe_overrides: false,
            settings: ProfileSettings::new(),
        });
    }

    let profiles = load_profiles_merged(&cli.profiles_dir, &cli.user_profiles_dir)
        .context("failed to load profiles")?;
    match profiles.get(name) {
        Some(profile) => Ok(profile.clone()),
        None => bail!("profile `{name}` not found"),
    }
}

/// Acquires an exclusive lock on the lock file (defaults to `/run/rigprofiled.lock`).
fn acquire_lock(lock_path: &Path) -> Result<File> {
    if let Some(parent) = lock_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create lock directory `{}`", parent.display()))?;
    }

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)
        .with_context(|| format!("failed to open lock file `{}`", lock_path.display()))?;

    file.try_lock_exclusive().with_context(|| {
        format!(
            "another rigprofilectl instance holds `{}`",
            lock_path.display()
        )
    })?;

    Ok(file)
}

fn print_plan_human(tx_plan: &TransactionPlan, show_unchanged: bool) {
    println!("Plan for profile '{}':", tx_plan.profile_name);

    let mut hidden_unchanged = 0usize;
    let mut printed_any = false;

    for plan in &tx_plan.plans {
        let visible_diffs: Vec<_> = plan
            .diffs
            .iter()
            .filter(|d| {
                if !show_unchanged && d.action == ChangeAction::Unchanged {
                    hidden_unchanged += 1;
                    return false;
                }
                true
            })
            .collect();

        if visible_diffs.is_empty() {
            continue;
        }

        printed_any = true;
        println!(" [{}]", plan.backend);
        for diff in visible_diffs {
            let symbol = match diff.action {
                ChangeAction::Set => "+",
                ChangeAction::RestoreDefault => "-",
                ChangeAction::Unchanged => "=",
                ChangeAction::SkippedMissingKey
                | ChangeAction::SkippedUnsupported
                | ChangeAction::SkippedExternalConflict => "~",
                ChangeAction::BlockedByPolicy => "!",
            };
            let current = diff.current.as_deref().unwrap_or("<none>");
            let desired = diff.desired.as_deref().unwrap_or("default");
            println!(" {symbol} {} : {current} -> {desired}", diff.key);
            if let Some(reason) = &diff.reason {
                println!(" ({reason})");
            }
        }
    }

    if !printed_any {
        println!(" No changes needed.");
    }
    if hidden_unchanged > 0 {
        println!("({hidden_unchanged} unchanged key(s) hidden; use --show-unchanged to display)");
    }

    for warn in &tx_plan.warnings {
        eprintln!("warning: {warn}");
    }
    if tx_plan.requires_reboot {
        println!("Reboot required: yes");
    } else {
        println!("Reboot required: no");
    }
}

fn print_json<T: Serialize>(value: &T) -> Result<()> {
    let serialized = serde_json::to_string_pretty(value)?;
    println!("{serialized}");
    Ok(())
}
