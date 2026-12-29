# rigprofiled

Lehký, modulární a **deklarativní** správce systémových profilů pro Linux (inspirovaný projektem `secure-profiled`), napsaný v Rustu s důrazem na bezpečné výchozí hodnoty a plnou vratnost změn.

## Klíčové vlastnosti

- **Striktně deklarativní přepínání profilů:** Při `plan` / `apply` se všechny dříve spravované klíče (zachycené v `baseline.json`), které v novém profilu chybí, automaticky vrátí na výchozí hodnotu distribuce (`default`).
- **Bezpečné zálohy (baseline) a LIFO rollback:** Před první změnou každého klíče se uloží původní stav do `/var/lib/rigprofiled/baseline.json`. Pokud aplikace některého backendu selže, předchozí změny se automaticky vrátí v opačném pořadí.
- **Idempotence a dry-run:** Příkaz `plan` ukáže přesný rozdíl oproti aktuálnímu stavu bez jakéhokoliv zápisu do systému. Opakované `apply` stejného profilu neprovede žádné zbytečné změny.
- **Čistá architektura bez unsafe kódu:** Workspace používá `unsafe_code = "forbid"` a odděluje jádro (`rigprofiled-core`) od CLI (`rigprofilectl`).

## Struktura repozitáře

- `crates/core` (`rigprofiled-core`) – jádro, validace katalogů, bezpečnostní politika, správa `baseline.json`, `TransactionRunner` a 5 backendů:
  - `sysctl` (`/etc/sysctl.d/90-rigprofiled.conf`)
  - `sysfs` (`/etc/tmpfiles.d/90-rigprofiled.conf`)
  - `limits` (`/etc/security/limits.d/90-rigprofiled.conf`)
  - `network_resolver` (`/etc/systemd/resolved.conf.d/90-rigprofiled.conf`)
  - `kargs` (přes `rpm-ostree` nebo `grubby`)
- `crates/cli` (`rigprofilectl`) – CLI rozhraní s podporou `--json` výstupu
- `data/catalog/` – TOML katalogy podporovaných parametrů a jejich rozsahů
- `data/profiles/` – ukázkové profily (`gaming-balanced.toml`, `desktop-hardening.toml`)
- `data/polkit/` – Polkit politika pro budoucí neprivilegované řízení

## Rychlý start a vývoj

### Kompilace a testy (funguje i v neprivilegovaném Podman kontejneru)

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets
cargo test --workspace
cargo deny check
```

Pro kompilaci release binárky:

```bash
cargo build --release
```

### Použití CLI (vyžaduje root oprávnění pro zápis změn)

```bash
# Výpis dostupných profilů a aktuálního stavu
./target/release/rigprofilectl list
./target/release/rigprofilectl status

# Dry-run plán (bez změn v systému)
sudo ./target/release/rigprofilectl plan gaming-balanced

# Aplikace profilu
sudo ./target/release/rigprofilectl apply gaming-balanced

# Přepnutí na jiný profil (chybějící klíče z předchozího se vrátí na default)
sudo ./target/release/rigprofilectl apply desktop-hardening

# Rollback podle baseline.json / úplný reset
sudo ./target/release/rigprofilectl rollback
sudo ./target/release/rigprofilectl reset
```

### End-to-end smoke test (pouze v testovací VM)

```bash
cargo build --release
sudo ./vm-smoke-test.sh
```

## License

Licensed under either of

* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
* MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
