# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-30

### Added
- **`rigprofiled-core` library (`unsafe_code = "forbid"`):**
  - Declarative TOML parameter catalogs (`sysctl`, `sysfs`, `limits`, `network_resolver`) and profile schema (`gaming-balanced`, `desktop-hardening`, plus virtual `distro-default`).
  - `PolicyEngine` with risk levels (`safe`, `tradeoff`, `expert`) and built-in security deny-list (`DEFAULT_DENY_RULES`).
  - Atomic `baseline.json` snapshot storage (`/var/lib/rigprofiled/baseline.json`) and shared `O_EXCL` atomic drop-in writer.
  - `TransactionRunner` with strictly declarative profile switching (restoring previously managed keys omitted from the target profile) and transactional LIFO rollback on failure.
  - Five MVP backends: `sysctl`, `sysfs` (`systemd-tmpfiles`), `limits` (`pam_limits`), `network_resolver` (`systemd-resolved`), and `kargs` (`rpm-ostree` / `grubby`).
- **`rigprofilectl` CLI:**
  - Commands: `list`, `status`, `plan` (with `--show-unchanged`), `apply`, `rollback`, and `reset`, all supporting `--json` output.
  - Exclusive lock handling (`/run/rigprofiled.lock`) with `O_NOFOLLOW`, regular-file verification, and `0o600` permissions.
  - `pkexec` safety guardrails blocking path overrides and `--allow-unsafe-overrides` when `PKEXEC_UID` is set.
- **Security & Testing:**
  - Strict catalog key and `/sys/` path validation, canonical integer checks, whitespace/control-char rejection, and symlink/size checks on baseline loading.
  - Unit and end-to-end backend integration test suites (`crates/core/tests/backends_e2e.rs`) plus VM smoke test script (`scripts/vm-smoke-test.sh`).
- **Packaging & Release:**
  - Polkit policy (`data/polkit/io.github.namar66.rigprofiled.policy`).
  - `Makefile` (`build`, `check`, `install`, `uninstall`, `dist`) and RPM spec (`packaging/rpm/rigprofiled.spec`).
  - GitHub Actions CI (`fmt`, `clippy -D warnings`, unit + E2E tests, `cargo doc -D warnings`, release build, staged install check, and `cargo-deny`) and tag-triggered release workflow.
