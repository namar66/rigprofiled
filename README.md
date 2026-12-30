# rigprofiled

A lightweight, modular, and **declarative** system profile manager for Linux (inspired by `secure-profiled`), written in Rust with a focus on safe defaults and full reversibility.

## Key Features

- **Strictly declarative profile switching:** During `plan` / `apply`, any previously managed keys (recorded in `baseline.json`) that are absent from the new profile are automatically restored to the distribution's default value (`default`).
- **Safe backups (baseline) and LIFO rollback:** Before modifying any key for the first time, its original state is saved to `/var/lib/rigprofiled/baseline.json`. If applying a backend fails, previously applied changes are automatically rolled back in reverse order.
- **Idempotency and dry-run:** The `plan` command shows the exact diff against the current state without writing anything to the system. Running `apply` repeatedly for the same profile performs no unnecessary changes.
- **Clean architecture with no unsafe code:** The workspace enforces `unsafe_code = "forbid"` and separates the core library (`rigprofiled-core`) from the CLI (`rigprofilectl`).

## Repository Structure

- `crates/core` (`rigprofiled-core`) – core logic, catalog validation, security policy, `baseline.json` management, `TransactionRunner`, and 5 backends:
  - `sysctl` (`/etc/sysctl.d/90-rigprofiled.conf`)
  - `sysfs` (`/etc/tmpfiles.d/90-rigprofiled.conf`)
  - `limits` (`/etc/security/limits.d/90-rigprofiled.conf`)
  - `network_resolver` (`/etc/systemd/resolved.conf.d/90-rigprofiled.conf`)
  - `kargs` (via `rpm-ostree` or `grubby`)
- `crates/cli` (`rigprofilectl`) – CLI interface with `--json` output support
- `data/catalog/` – TOML catalogs of supported parameters and their valid ranges (`sysctl`, `sysfs`, `limits`, `network`, `kargs`)
- `data/profiles/` – built-in profiles (`gaming-balanced.toml`, `desktop-hardening.toml`, `laptop-powersave.toml`, `audio-lowlatency.toml`)
- `data/polkit/` – Polkit policy for administrative execution and future D-Bus daemon support
- `packaging/rpm/` – RPM spec file (`rigprofiled.spec`) for Fedora and RPM-based distributions
- `scripts/` – end-to-end VM smoke test script (`vm-smoke-test.sh`)

## Quick Start & Development

### Building and Testing (works in an unprivileged Podman container as well)

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo deny check
```

To build the release binary:

```bash
make build
```

### Installation & Packaging

Install the release binary, TOML catalogs, built-in profiles, Polkit policy, and required system directories (`/etc/rigprofiled/profiles`, `/var/lib/rigprofiled`):

```bash
make build
sudo make install
```

Standard packaging overrides such as `DESTDIR`, `PREFIX`, `SYSCONFDIR`, and `LOCALSTATEDIR` are supported (for example, `make install DESTDIR=/tmp/stage`). To remove installed files (while keeping `/etc/rigprofiled/profiles` and `/var/lib/rigprofiled/baseline.json`):

```bash
sudo make uninstall
```

An RPM spec file is available at `packaging/rpm/rigprofiled.spec`. A source tarball matching the spec's `Source0` layout can be generated with `make dist`.

### CLI Usage (requires root privileges to write system changes)

By default, `rigprofilectl` reads catalogs from `/usr/share/rigprofiled/catalog` and profiles from `/usr/share/rigprofiled/profiles` (with user overrides in `/etc/rigprofiled/profiles`). When running directly from a repository checkout, pass `--catalog-dir data/catalog --profiles-dir data/profiles`.

```bash
# List available profiles and inspect current status
rigprofilectl list
rigprofilectl status

# Dry-run plan (no changes written to the system)
sudo rigprofilectl plan gaming-balanced

# Apply a profile
sudo rigprofilectl apply gaming-balanced

# Switch to another profile (keys missing from the new profile revert to default)
sudo rigprofilectl apply desktop-hardening

# Roll back using baseline.json / full reset
sudo rigprofilectl rollback
sudo rigprofilectl reset
```

### End-to-End Smoke Test (disposable test VM only)

```bash
make build
sudo ./scripts/vm-smoke-test.sh
```

## License

Licensed under either of

* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
* MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
