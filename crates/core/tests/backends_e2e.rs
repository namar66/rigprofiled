//! End-to-end integration tests for all `rigprofiled-core` backends and `TransactionRunner`
//! using isolated temporary directories via custom `*Paths` configurations.

use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rigprofiled_core::{
    Backend, BackendBaseline, BackendKind, BaselineStore, Catalog, ChangeAction, DefaultSource,
    KargsBackend, KargsPaths, LimitsBackend, LimitsPaths, NetworkResolverBackend, PolicyConfig,
    PolicyEngine, Profile, ResolverPaths, SysctlBackend, SysctlPaths, SysfsBackend, SysfsPaths,
    TransactionError, TransactionRunner,
};

static SANDBOX_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempSandbox {
    root: PathBuf,
}

impl TempSandbox {
    fn new(name: &str) -> Self {
        let seq = SANDBOX_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "rigprofiled-e2e-{name}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        Self { root }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn write_file(&self, rel: &str, content: &str) -> PathBuf {
        let path = self.path(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, content).unwrap();
        path
    }

    fn write_executable(&self, rel: &str, content: &str) -> PathBuf {
        let path = self.write_file(rel, content);
        fs::set_permissions(&path, Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn read(&self, rel: &str) -> String {
        fs::read_to_string(self.path(rel)).unwrap()
    }
}

impl Drop for TempSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn repo_data_dir(subdir: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../data")
        .join(subdir)
}

fn make_mock_sysctl_bin(sb: &TempSandbox, dropin: &Path, proc_root: &Path, log: &Path) -> PathBuf {
    let script = format!(
        "#!/bin/sh\n\
set -eu\n\
echo \"$@\" >> '{log}'\n\
DROPIN='{dropin}'\n\
PROC_ROOT='{proc_root}'\n\
[ -f \"$DROPIN\" ] || exit 0\n\
while IFS= read -r line; do\n\
  case \"$line\" in\n\
    ''|\\#*|\\;*) continue ;;\n\
  esac\n\
  key=\"${{line%%=*}}\"\n\
  val=\"${{line#*=}}\"\n\
  key=\"$(printf '%s' \"$key\" | tr -d ' \\t' | sed 's/^-//')\"\n\
  val=\"$(printf '%s' \"$val\" | sed 's/^[ \\t]*//;s/[ \\t]*$//')\"\n\
  rel=\"$(printf '%s' \"$key\" | tr '.' '/')\"\n\
  target=\"$PROC_ROOT/$rel\"\n\
  if [ -f \"$target\" ]; then\n\
    printf '%s\\n' \"$val\" > \"$target\"\n\
  fi\n\
done < \"$DROPIN\"\n",
        log = log.display(),
        dropin = dropin.display(),
        proc_root = proc_root.display(),
    );
    sb.write_executable("bin/mock-systemd-sysctl", &script)
}

fn make_mock_tmpfiles_bin(sb: &TempSandbox, sys_root: &Path, log: &Path) -> PathBuf {
    let script = format!(
        "#!/bin/sh\n\
set -eu\n\
echo \"$@\" >> '{log}'\n\
DROPIN=\"$2\"\n\
SYS_ROOT='{sys_root}'\n\
[ -f \"$DROPIN\" ] || exit 0\n\
while read -r typ path _m _u _g _a val; do\n\
  [ \"$typ\" = \"w\" ] || continue\n\
  rel=\"${{path#/sys/}}\"\n\
  target=\"$SYS_ROOT/$rel\"\n\
  if [ -f \"$target\" ]; then\n\
    printf '%s\\n' \"$val\" > \"$target\"\n\
  fi\n\
done < \"$DROPIN\"\n",
        log = log.display(),
        sys_root = sys_root.display(),
    );
    sb.write_executable("bin/mock-systemd-tmpfiles", &script)
}

fn make_logging_bin(sb: &TempSandbox, rel: &str, log: &Path, exit_code: i32) -> PathBuf {
    let script = format!(
        "#!/bin/sh\nset -eu\necho \"$@\" >> '{}'\nexit {exit_code}\n",
        log.display()
    );
    sb.write_executable(rel, &script)
}

#[test]
fn sysctl_backend_e2e_plan_apply_idempotency_and_rollback() {
    let sb = TempSandbox::new("sysctl");
    sb.write_file("proc/sys/vm/swappiness", "60\n");
    sb.write_file("proc/sys/kernel/split_lock_mitigate", "1\n");
    sb.write_file("usr/lib/sysctl.d/50-distro.conf", "vm.swappiness = 60\n");

    let proc_root = sb.path("proc/sys");
    let dropin = sb.path("etc/sysctl.d/90-rigprofiled.conf");
    let log = sb.path("logs/sysctl.log");
    fs::create_dir_all(log.parent().unwrap()).unwrap();
    let bin = make_mock_sysctl_bin(&sb, &dropin, &proc_root, &log);

    let backend = SysctlBackend::with_paths(SysctlPaths {
        proc_sys_root: proc_root,
        dropin_path: dropin.clone(),
        search_dirs: vec![
            (sb.path("usr/lib/sysctl.d"), DefaultSource::DistroDropIn),
            (sb.path("etc/sysctl.d"), DefaultSource::SystemCustomDropIn),
        ],
        systemd_sysctl_bin: bin,
    });

    let caps = backend.detect().unwrap();
    assert!(caps.available);
    assert_eq!(caps.provider.as_deref(), Some("systemd-sysctl"));

    let defaults = backend
        .read_defaults(&["vm.swappiness", "kernel.split_lock_mitigate"])
        .unwrap();
    assert_eq!(
        defaults["vm.swappiness"].source,
        DefaultSource::DistroDropIn
    );
    assert_eq!(
        defaults["kernel.split_lock_mitigate"].source,
        DefaultSource::KernelBuiltin
    );

    let baseline = BackendBaseline {
        backend: Some(BackendKind::Sysctl),
        kernel_release: Some("6.12.0-test".to_string()),
        entries: defaults,
    };

    let mut desired = BTreeMap::new();
    desired.insert("vm.swappiness".to_string(), "150".to_string());
    desired.insert("kernel.split_lock_mitigate".to_string(), "0".to_string());

    let plan = backend.plan(&desired, &baseline).unwrap();
    assert!(plan.has_changes());

    let report = backend.apply(&plan).unwrap();
    assert_eq!(report.applied_keys.len(), 2);
    assert!(dropin.is_file());
    assert_eq!(sb.read("proc/sys/vm/swappiness").trim(), "150");
    assert_eq!(sb.read("proc/sys/kernel/split_lock_mitigate").trim(), "0");
    assert!(
        sb.read("logs/sysctl.log")
            .contains("--prefix=vm.swappiness")
    );

    // Idempotent second plan must have no changes.
    let plan2 = backend.plan(&desired, &baseline).unwrap();
    assert!(!plan2.has_changes());

    // Rollback removes drop-in and restores runtime values from baseline.
    let rb = backend.rollback(&baseline).unwrap();
    assert_eq!(rb.restored_keys.len(), 2);
    assert!(!dropin.exists());
    assert_eq!(sb.read("proc/sys/vm/swappiness").trim(), "60");
    assert_eq!(sb.read("proc/sys/kernel/split_lock_mitigate").trim(), "1");
}

#[test]
fn sysfs_backend_e2e_plan_apply_idempotency_and_rollback() {
    let sb = TempSandbox::new("sysfs");
    sb.write_file(
        "sys/kernel/mm/transparent_hugepage/enabled",
        "always [madvise] never\n",
    );
    sb.write_file(
        "sys/kernel/mm/transparent_hugepage/defrag",
        "always defer [defer+madvise] madvise never\n",
    );

    let sys_root = sb.path("sys");
    let dropin = sb.path("etc/tmpfiles.d/90-rigprofiled.conf");
    let log = sb.path("logs/tmpfiles.log");
    fs::create_dir_all(log.parent().unwrap()).unwrap();
    let bin = make_mock_tmpfiles_bin(&sb, &sys_root, &log);

    let catalog = Catalog::load_from_dir(&repo_data_dir("catalog")).unwrap();
    let backend = SysfsBackend::from_catalog_with_paths(
        &catalog,
        SysfsPaths {
            sys_root,
            dropin_path: dropin.clone(),
            search_dirs: vec![(sb.path("etc/tmpfiles.d"), DefaultSource::SystemCustomDropIn)],
            systemd_tmpfiles_bin: bin,
        },
    );

    assert!(backend.detect().unwrap().available);
    let defaults = backend
        .read_defaults(&[
            "transparent_hugepage.enabled",
            "transparent_hugepage.defrag",
        ])
        .unwrap();
    assert_eq!(defaults["transparent_hugepage.enabled"].value, "madvise");
    assert_eq!(
        defaults["transparent_hugepage.defrag"].value,
        "defer+madvise"
    );

    let baseline = BackendBaseline {
        backend: Some(BackendKind::Sysfs),
        kernel_release: Some("6.12.0-test".to_string()),
        entries: defaults,
    };

    let mut desired = BTreeMap::new();
    desired.insert(
        "transparent_hugepage.enabled".to_string(),
        "never".to_string(),
    );
    desired.insert(
        "transparent_hugepage.defrag".to_string(),
        "madvise".to_string(),
    );

    let plan = backend.plan(&desired, &baseline).unwrap();
    assert!(plan.has_changes());

    let report = backend.apply(&plan).unwrap();
    assert_eq!(report.applied_keys.len(), 2);
    assert!(dropin.is_file());
    assert_eq!(
        sb.read("sys/kernel/mm/transparent_hugepage/enabled").trim(),
        "never"
    );
    assert_eq!(
        sb.read("sys/kernel/mm/transparent_hugepage/defrag").trim(),
        "madvise"
    );

    let plan2 = backend.plan(&desired, &baseline).unwrap();
    assert!(!plan2.has_changes());

    let rb = backend.rollback(&baseline).unwrap();
    assert_eq!(rb.restored_keys.len(), 2);
    assert!(!dropin.exists());
    assert_eq!(
        sb.read("sys/kernel/mm/transparent_hugepage/enabled").trim(),
        "madvise"
    );
    assert_eq!(
        sb.read("sys/kernel/mm/transparent_hugepage/defrag").trim(),
        "defer+madvise"
    );
}

#[test]
fn limits_backend_e2e_plan_apply_and_rollback() {
    let sb = TempSandbox::new("limits");
    sb.write_file(
        "etc/security/limits.d/20-distro.conf",
        "@wheel soft nofile 4096\n",
    );

    let dropin = sb.path("etc/security/limits.d/90-rigprofiled.conf");
    let backend = LimitsBackend::with_paths(LimitsPaths {
        dropin_path: dropin.clone(),
        limits_d_dir: sb.path("etc/security/limits.d"),
        target_domain: "@wheel".to_string(),
    });

    assert!(backend.detect().unwrap().available);
    let defaults = backend
        .read_defaults(&["limits.nofile_soft", "limits.nofile_hard"])
        .unwrap();
    assert_eq!(defaults["limits.nofile_soft"].value, "4096");
    assert_eq!(defaults["limits.nofile_hard"].value, "default");

    let baseline = BackendBaseline {
        backend: Some(BackendKind::Limits),
        kernel_release: None,
        entries: defaults,
    };

    let mut desired = BTreeMap::new();
    desired.insert("limits.nofile_soft".to_string(), "65536".to_string());
    desired.insert("limits.nofile_hard".to_string(), "524288".to_string());

    let plan = backend.plan(&desired, &baseline).unwrap();
    assert!(plan.has_changes());
    backend.apply(&plan).unwrap();

    let rendered = fs::read_to_string(&dropin).unwrap();
    assert!(rendered.contains("@wheel soft nofile 65536\n"));
    assert!(rendered.contains("@wheel hard nofile 524288\n"));

    assert!(!backend.plan(&desired, &baseline).unwrap().has_changes());

    let rb = backend.rollback(&baseline).unwrap();
    assert_eq!(rb.restored_keys.len(), 2);
    assert!(!dropin.exists());
}

#[test]
fn network_resolver_backend_e2e_plan_apply_and_rollback() {
    let sb = TempSandbox::new("resolver");
    let resolved_bin = sb.write_executable("bin/systemd-resolved", "#!/bin/sh\nexit 0\n");
    let log = sb.path("logs/systemctl.log");
    fs::create_dir_all(log.parent().unwrap()).unwrap();
    let systemctl_bin = make_logging_bin(&sb, "bin/systemctl", &log, 0);
    let dropin = sb.path("etc/systemd/resolved.conf.d/90-rigprofiled.conf");

    let backend = NetworkResolverBackend::with_paths(ResolverPaths {
        dropin_path: dropin.clone(),
        search_dirs: vec![(
            sb.path("etc/systemd/resolved.conf.d"),
            DefaultSource::SystemCustomDropIn,
        )],
        systemctl_bin,
        resolved_bin,
    });

    assert!(backend.detect().unwrap().available);
    let baseline = BackendBaseline::default();

    let mut desired = BTreeMap::new();
    desired.insert("dns.dnssec".to_string(), "yes".to_string());
    desired.insert("dns.llmnr".to_string(), "no".to_string());

    let plan = backend.plan(&desired, &baseline).unwrap();
    assert!(plan.has_changes());
    backend.apply(&plan).unwrap();

    let rendered = fs::read_to_string(&dropin).unwrap();
    assert!(rendered.contains("[Resolve]\n"));
    assert!(rendered.contains("DNSSEC=yes\n"));
    assert!(rendered.contains("LLMNR=no\n"));
    assert_eq!(sb.read("logs/systemctl.log").lines().count(), 1);

    assert!(!backend.plan(&desired, &baseline).unwrap().has_changes());

    let rb = backend.rollback(&baseline).unwrap();
    assert_eq!(rb.restored_keys.len(), 2);
    assert!(!dropin.exists());
    assert_eq!(sb.read("logs/systemctl.log").lines().count(), 2);
}

#[test]
fn kargs_backend_e2e_grubby_and_rpm_ostree() {
    let sb = TempSandbox::new("kargs");
    let cmdline = sb.write_file("proc/cmdline", "BOOT_IMAGE=/vmlinuz root=UUID=test quiet\n");
    let grubby_log = sb.path("logs/grubby.log");
    let ostree_log = sb.path("logs/ostree.log");
    fs::create_dir_all(grubby_log.parent().unwrap()).unwrap();
    let grubby_bin = make_logging_bin(&sb, "bin/grubby", &grubby_log, 0);
    let ostree_bin = make_logging_bin(&sb, "bin/rpm-ostree", &ostree_log, 0);
    let ostree_marker = sb.path("run/ostree-booted");

    // 1. Grubby mode (ostree marker absent).
    let grubby = KargsBackend::with_paths(KargsPaths {
        cmdline_path: cmdline.clone(),
        rpm_ostree_bin: ostree_bin.clone(),
        grubby_bin: grubby_bin.clone(),
        ostree_marker: ostree_marker.clone(),
    });
    assert_eq!(grubby.detect().unwrap().provider.as_deref(), Some("grubby"));

    let baseline = BackendBaseline {
        backend: Some(BackendKind::Kargs),
        kernel_release: None,
        entries: grubby.read_defaults(&["preempt"]).unwrap(),
    };
    let mut desired = BTreeMap::new();
    desired.insert("preempt".to_string(), "full".to_string());

    let plan = grubby.plan(&desired, &baseline).unwrap();
    assert!(plan.requires_reboot);
    assert!(grubby.apply(&plan).unwrap().reboot_required);
    assert!(
        sb.read("logs/grubby.log")
            .contains("--update-kernel=ALL --args=preempt=full")
    );

    grubby.rollback(&baseline).unwrap();
    assert!(
        sb.read("logs/grubby.log")
            .contains("--update-kernel=ALL --remove-args=preempt")
    );

    // 2. rpm-ostree mode (ostree marker present).
    sb.write_file("run/ostree-booted", "");
    let ostree = KargsBackend::with_paths(KargsPaths {
        cmdline_path: cmdline,
        rpm_ostree_bin: ostree_bin,
        grubby_bin,
        ostree_marker,
    });
    assert_eq!(
        ostree.detect().unwrap().provider.as_deref(),
        Some("rpm-ostree")
    );

    let plan = ostree.plan(&desired, &baseline).unwrap();
    ostree.apply(&plan).unwrap();
    assert!(
        sb.read("logs/ostree.log")
            .contains("kargs --replace=preempt=full")
    );

    ostree.rollback(&baseline).unwrap();
    assert!(
        sb.read("logs/ostree.log")
            .contains("kargs --delete-if-present=preempt")
    );
}

fn populate_sandbox_kernel_files(sb: &TempSandbox) {
    let sysctl_defaults = [
        ("proc/sys/vm/max_map_count", "65530\n"),
        ("proc/sys/vm/page-cluster", "3\n"),
        ("proc/sys/vm/vfs_cache_pressure", "100\n"),
        ("proc/sys/vm/compaction_proactiveness", "20\n"),
        ("proc/sys/kernel/split_lock_mitigate", "1\n"),
        ("proc/sys/kernel/kptr_restrict", "1\n"),
        ("proc/sys/kernel/dmesg_restrict", "0\n"),
        ("proc/sys/kernel/yama/ptrace_scope", "1\n"),
        ("proc/sys/net/core/bpf_jit_harden", "0\n"),
        ("proc/sys/net/core/default_qdisc", "fq_codel\n"),
        ("proc/sys/net/ipv4/tcp_congestion_control", "cubic\n"),
        ("proc/sys/net/ipv4/tcp_fastopen", "1\n"),
    ];
    for (rel, val) in sysctl_defaults {
        sb.write_file(rel, val);
    }

    sb.write_file(
        "sys/kernel/mm/transparent_hugepage/enabled",
        "always [madvise] never\n",
    );
    sb.write_file(
        "sys/kernel/mm/transparent_hugepage/defrag",
        "always defer [madvise] never\n",
    );
    fs::create_dir_all(sb.path("etc/security/limits.d")).unwrap();
    fs::create_dir_all(sb.path("logs")).unwrap();
}

fn build_sandbox_runner<'a>(
    sb: &TempSandbox,
    catalog: &'a Catalog,
    policy: &'a PolicyEngine<'a>,
    systemctl_exit_code: i32,
) -> TransactionRunner<'a> {
    let sysctl_dropin = sb.path("etc/sysctl.d/90-rigprofiled.conf");
    let sysctl_bin = make_mock_sysctl_bin(
        sb,
        &sysctl_dropin,
        &sb.path("proc/sys"),
        &sb.path("logs/sysctl.log"),
    );
    let tmpfiles_bin = make_mock_tmpfiles_bin(sb, &sb.path("sys"), &sb.path("logs/tmpfiles.log"));
    let resolved_bin = sb.write_executable("bin/systemd-resolved", "#!/bin/sh\nexit 0\n");
    let systemctl_bin = make_logging_bin(
        sb,
        "bin/systemctl",
        &sb.path("logs/systemctl.log"),
        systemctl_exit_code,
    );

    let mut runner = TransactionRunner::new(catalog, policy);
    runner.register_backend(Box::new(SysctlBackend::with_paths(SysctlPaths {
        proc_sys_root: sb.path("proc/sys"),
        dropin_path: sysctl_dropin,
        search_dirs: vec![(sb.path("etc/sysctl.d"), DefaultSource::SystemCustomDropIn)],
        systemd_sysctl_bin: sysctl_bin,
    })));
    runner.register_backend(Box::new(SysfsBackend::from_catalog_with_paths(
        catalog,
        SysfsPaths {
            sys_root: sb.path("sys"),
            dropin_path: sb.path("etc/tmpfiles.d/90-rigprofiled.conf"),
            search_dirs: vec![(sb.path("etc/tmpfiles.d"), DefaultSource::SystemCustomDropIn)],
            systemd_tmpfiles_bin: tmpfiles_bin,
        },
    )));
    runner.register_backend(Box::new(LimitsBackend::with_paths(LimitsPaths {
        dropin_path: sb.path("etc/security/limits.d/90-rigprofiled.conf"),
        limits_d_dir: sb.path("etc/security/limits.d"),
        target_domain: "@wheel".to_string(),
    })));
    runner.register_backend(Box::new(NetworkResolverBackend::with_paths(
        ResolverPaths {
            dropin_path: sb.path("etc/systemd/resolved.conf.d/90-rigprofiled.conf"),
            search_dirs: vec![(
                sb.path("etc/systemd/resolved.conf.d"),
                DefaultSource::SystemCustomDropIn,
            )],
            systemctl_bin,
            resolved_bin,
        },
    )));
    runner
}

#[test]
fn transaction_runner_e2e_declarative_profile_switching_and_rollback() {
    let sb = TempSandbox::new("tx-switch");
    populate_sandbox_kernel_files(&sb);

    let catalog = Catalog::load_from_dir(&repo_data_dir("catalog")).unwrap();
    let gaming =
        Profile::load_from_path(&repo_data_dir("profiles").join("gaming-balanced.toml")).unwrap();
    let hardening =
        Profile::load_from_path(&repo_data_dir("profiles").join("desktop-hardening.toml")).unwrap();

    let policy = PolicyEngine::new(gaming.policy_config());
    let runner = build_sandbox_runner(&sb, &catalog, &policy, 0);

    let baseline_path = sb.path("var/lib/rigprofiled/baseline.json");
    let mut baseline = BaselineStore::load_or_default(&baseline_path).unwrap();

    // 1. Apply gaming-balanced.
    let plan1 = runner
        .plan(
            &gaming.name,
            &gaming.settings,
            &mut baseline,
            Some("6.12.0"),
        )
        .unwrap();
    assert!(plan1.has_changes());
    baseline.save_atomic(&baseline_path).unwrap();
    runner.apply(&plan1, &baseline).unwrap();

    assert_eq!(sb.read("proc/sys/vm/page-cluster").trim(), "0");
    assert_eq!(sb.read("proc/sys/kernel/split_lock_mitigate").trim(), "0");
    assert!(
        sb.path("etc/security/limits.d/90-rigprofiled.conf")
            .is_file()
    );

    // Idempotent re-plan of gaming-balanced.
    let plan_idemp = runner
        .plan(
            &gaming.name,
            &gaming.settings,
            &mut baseline,
            Some("6.12.0"),
        )
        .unwrap();
    assert!(!plan_idemp.has_changes());

    // 2. Declaratively switch to desktop-hardening: omitted gaming keys revert to baseline.
    let plan2 = runner
        .plan(
            &hardening.name,
            &hardening.settings,
            &mut baseline,
            Some("6.12.0"),
        )
        .unwrap();
    assert!(plan2.has_changes());
    let sysctl_plan = plan2
        .plans
        .iter()
        .find(|p| p.backend == BackendKind::Sysctl)
        .unwrap();
    assert!(
        sysctl_plan
            .diffs
            .iter()
            .any(|d| d.key == "vm.page-cluster" && d.action == ChangeAction::RestoreDefault)
    );

    baseline.save_atomic(&baseline_path).unwrap();
    runner.apply(&plan2, &baseline).unwrap();

    assert_eq!(sb.read("proc/sys/vm/page-cluster").trim(), "3");
    assert_eq!(sb.read("proc/sys/kernel/kptr_restrict").trim(), "2");
    assert!(
        !sb.path("etc/security/limits.d/90-rigprofiled.conf")
            .exists()
    );

    // 3. Full rollback removes all remaining drop-ins and restores original sysctl values.
    let reloaded = BaselineStore::load_from_path(&baseline_path).unwrap();
    runner.rollback_all(&reloaded).unwrap();

    assert!(!sb.path("etc/sysctl.d/90-rigprofiled.conf").exists());
    assert!(!sb.path("etc/tmpfiles.d/90-rigprofiled.conf").exists());
    assert!(
        !sb.path("etc/systemd/resolved.conf.d/90-rigprofiled.conf")
            .exists()
    );
    assert_eq!(sb.read("proc/sys/kernel/kptr_restrict").trim(), "1");
    assert_eq!(sb.read("proc/sys/kernel/dmesg_restrict").trim(), "0");
}

#[test]
fn transaction_runner_e2e_lifo_rollback_on_backend_failure() {
    let sb = TempSandbox::new("tx-lifo-fail");
    populate_sandbox_kernel_files(&sb);

    let catalog = Catalog::load_from_dir(&repo_data_dir("catalog")).unwrap();
    let gaming =
        Profile::load_from_path(&repo_data_dir("profiles").join("gaming-balanced.toml")).unwrap();
    let policy = PolicyEngine::new(PolicyConfig::default());

    // Force NetworkResolverBackend (last in BTreeMap order) to fail during systemctl reload.
    let runner = build_sandbox_runner(&sb, &catalog, &policy, 1);
    let mut baseline = BaselineStore::default();

    let plan = runner
        .plan(
            &gaming.name,
            &gaming.settings,
            &mut baseline,
            Some("6.12.0"),
        )
        .unwrap();
    let err = runner.apply(&plan, &baseline).unwrap_err();

    match err {
        TransactionError::ApplyFailedWithRollback {
            failed_backend,
            rollback_errors,
            ..
        } => {
            assert_eq!(failed_backend, BackendKind::NetworkResolver);
            assert_eq!(rollback_errors, [] as [String; 0]);
        }
        other => panic!("expected ApplyFailedWithRollback, got {other:?}"),
    }

    // Previously applied sysctl, sysfs, and limits backends must have been rolled back.
    assert!(!sb.path("etc/sysctl.d/90-rigprofiled.conf").exists());
    assert!(!sb.path("etc/tmpfiles.d/90-rigprofiled.conf").exists());
    assert!(
        !sb.path("etc/security/limits.d/90-rigprofiled.conf")
            .exists()
    );
    assert_eq!(sb.read("proc/sys/vm/page-cluster").trim(), "3");
    assert_eq!(sb.read("proc/sys/kernel/split_lock_mitigate").trim(), "1");
}

#[test]
fn shipped_profiles_validate_against_shipped_catalogs_and_policy() {
    let catalog = Catalog::load_from_dir(&repo_data_dir("catalog")).unwrap();
    assert!(catalog.get(BackendKind::Kargs, "preempt").is_some());
    assert!(
        catalog
            .validate_setting(BackendKind::Kargs, "mitigations", "off")
            .is_err()
    );

    let profiles_dir = repo_data_dir("profiles");
    let empty_user_dir = Path::new("/nonexistent-rigprofiled-user-profiles");
    let profiles = rigprofiled_core::load_profiles_merged(&profiles_dir, empty_user_dir).unwrap();
    assert!(profiles.len() >= 4);

    for (name, profile) in &profiles {
        let policy = PolicyEngine::new(profile.policy_config());
        let runner = TransactionRunner::new(&catalog, &policy);
        let warnings = runner
            .validate(&profile.settings)
            .unwrap_or_else(|err| panic!("shipped profile `{name}` failed validation: {err}"));
        assert_eq!(
            warnings,
            [] as [String; 0],
            "shipped profile `{name}` should not emit unsafe override warnings"
        );
    }
}
