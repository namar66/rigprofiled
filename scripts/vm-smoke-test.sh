#!/usr/bin/env bash
# VM smoke test pro rigprofilectl (určeno ke spuštění v testovací VM jako root).
# Ověří: list, status, plan, apply, idempotenci, drop-in soubory, baseline.json,
#        přepnutí profilu (gaming-balanced -> desktop-hardening), rollback a reset.
#
# Použití v testovací VM (z kořene repozitáře po `cargo build --release`):
#   sudo ./scripts/vm-smoke-test.sh
#
# Volitelné proměnné prostředí:
#   RIGPROFILECTL=/cesta/k/binárce   (výchozí: ./target/release/rigprofilectl, pak /usr/bin/rigprofilectl)
#   CATALOG_DIR=./data/catalog
#   PROFILES_DIR=./data/profiles
#   SKIP_CLEANUP=1                   (ponechá drop-iny a baseline po skončení testu)

set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Chyba: skript musí běžet jako root (použij sudo) uvnitř testovací VM." >&2
  exit 1
fi

BIN="${RIGPROFILECTL:-}"
if [[ -z "${BIN}" ]]; then
  if [[ -x "./target/release/rigprofilectl" ]]; then
    BIN="./target/release/rigprofilectl"
  elif [[ -x "./target/debug/rigprofilectl" ]]; then
    BIN="./target/debug/rigprofilectl"
  elif command -v rigprofilectl >/dev/null 2>&1; then
    BIN="$(command -v rigprofilectl)"
  else
    echo "Chyba: binárka rigprofilectl nenalezena. Spusť nejdřív: cargo build --release" >&2
    exit 1
  fi
fi

CATALOG_DIR="${CATALOG_DIR:-./data/catalog}"
PROFILES_DIR="${PROFILES_DIR:-./data/profiles}"
USER_PROFILES_DIR="${USER_PROFILES_DIR:-/etc/rigprofiled/profiles}"
BASELINE_PATH="${BASELINE_PATH:-/var/lib/rigprofiled/baseline.json}"
LOCK_PATH="${LOCK_PATH:-/run/rigprofiled.lock}"

COMMON_ARGS=(
  --catalog-dir "${CATALOG_DIR}"
  --profiles-dir "${PROFILES_DIR}"
  --user-profiles-dir "${USER_PROFILES_DIR}"
  --baseline-path "${BASELINE_PATH}"
  --lock-path "${LOCK_PATH}"
)

DROPINS=(
  "/etc/sysctl.d/90-rigprofiled.conf"
  "/etc/tmpfiles.d/90-rigprofiled.conf"
  "/etc/security/limits.d/90-rigprofiled.conf"
  "/etc/systemd/resolved.conf.d/90-rigprofiled.conf"
)

PASS_COUNT=0
FAIL_COUNT=0

step() {
  echo
  echo "=== $* ==="
}

pass() {
  echo "[OK] $*"
  PASS_COUNT=$((PASS_COUNT + 1))
}

fail() {
  echo "[FAIL] $*" >&2
  FAIL_COUNT=$((FAIL_COUNT + 1))
}

assert_file_exists() {
  local path="$1"
  if [[ -f "${path}" ]]; then
    pass "Existuje soubor: ${path}"
  else
    fail "Chybí očekávaný soubor: ${path}"
  fi
}

assert_file_absent() {
  local path="$1"
  if [[ ! -e "${path}" ]]; then
    pass "Odstraněn soubor: ${path}"
  else
    fail "Soubor stále existuje: ${path}"
  fi
}

assert_valid_json() {
  local label="$1"
  local payload="$2"
  if command -v jq >/dev/null 2>&1; then
    if printf '%s' "${payload}" | jq -e . >/dev/null 2>&1; then
      pass "Validní JSON: ${label}"
    else
      fail "Nevalidní JSON: ${label}"
    fi
  elif command -v python3 >/dev/null 2>&1; then
    if printf '%s' "${payload}" | python3 -m json.tool >/dev/null 2>&1; then
      pass "Validní JSON: ${label}"
    else
      fail "Nevalidní JSON: ${label}"
    fi
  else
    echo "[SKIP] Kontrola JSON pro '${label}' (chybí jq i python3)"
  fi
}

cleanup() {
  if [[ "${SKIP_CLEANUP:-0}" == "1" ]]; then
    echo
    echo "SKIP_CLEANUP=1 – aktuální stav systému ponechán beze změny."
    return
  fi
  echo
  echo "--- Cleanup: reset systému do výchozího stavu ---"
  "${BIN}" "${COMMON_ARGS[@]}" reset >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "Používám binárku: ${BIN}"
echo "Katalog:          ${CATALOG_DIR}"
echo "Profily:          ${PROFILES_DIR}"
echo "Baseline:         ${BASELINE_PATH}"
echo "Jádro:            $(uname -r)"

# 1. list
step "1. Výpis profilů (list & list --json)"
"${BIN}" "${COMMON_ARGS[@]}" list
LIST_JSON="$("${BIN}" "${COMMON_ARGS[@]}" --json list)"
assert_valid_json "list" "${LIST_JSON}"

# 2. status (před aplikací)
step "2. Výchozí status"
"${BIN}" "${COMMON_ARGS[@]}" status
STATUS_JSON="$("${BIN}" "${COMMON_ARGS[@]}" --json status)"
assert_valid_json "status" "${STATUS_JSON}"

# 3. plan gaming-balanced
step "3. Dry-run plán: gaming-balanced"
"${BIN}" "${COMMON_ARGS[@]}" plan gaming-balanced
PLAN_JSON="$("${BIN}" "${COMMON_ARGS[@]}" --json plan gaming-balanced)"
assert_valid_json "plan gaming-balanced" "${PLAN_JSON}"

# 4. apply gaming-balanced
step "4. Aplikace profilu: gaming-balanced"
"${BIN}" "${COMMON_ARGS[@]}" apply gaming-balanced
assert_file_exists "${BASELINE_PATH}"
assert_file_exists "/etc/sysctl.d/90-rigprofiled.conf"
assert_file_exists "/etc/tmpfiles.d/90-rigprofiled.conf"
assert_file_exists "/etc/security/limits.d/90-rigprofiled.conf"

if [[ -f /etc/systemd/resolved.conf.d/90-rigprofiled.conf ]]; then
  pass "Vytvořen drop-in systemd-resolved"
else
  echo "[INFO] /etc/systemd/resolved.conf.d/90-rigprofiled.conf nevytvořen (pravděpodobně chybí systemd-resolved)"
fi

echo "--- Vybrané runtime hodnoty po gaming-balanced ---"
for key in vm.max_map_count kernel.split_lock_mitigate net.core.default_qdisc net.ipv4.tcp_congestion_control; do
  val="$(sysctl -n "${key}" 2>/dev/null || echo "<nedostupné>")"
  echo "  ${key} = ${val}"
done
if [[ -r /sys/kernel/mm/transparent_hugepage/enabled ]]; then
  echo "  THP enabled = $(cat /sys/kernel/mm/transparent_hugepage/enabled)"
fi

# 5. Idempotence
step "5. Idempotence (opakované plan & apply gaming-balanced)"
IDEMP_OUT="$("${BIN}" "${COMMON_ARGS[@]}" apply gaming-balanced)"
echo "${IDEMP_OUT}"
if [[ "${IDEMP_OUT}" == *"already active"* ]]; then
  pass "Opakovaná aplikace gaming-balanced je idempotentní"
else
  echo "[INFO] Opakovaná aplikace hlásí změny (zkontroluj, zda nějaký klíč jádro nepodporuje nebo nepřepisuje)"
fi

# 6. Přepnutí na desktop-hardening
step "6. Plán a aplikace profilu: desktop-hardening"
"${BIN}" "${COMMON_ARGS[@]}" plan desktop-hardening
"${BIN}" "${COMMON_ARGS[@]}" apply desktop-hardening

echo "--- Vybrané runtime hodnoty po desktop-hardening ---"
for key in kernel.kptr_restrict kernel.dmesg_restrict kernel.yama.ptrace_scope net.core.bpf_jit_harden kernel.split_lock_mitigate; do
  val="$(sysctl -n "${key}" 2>/dev/null || echo "<nedostupné>")"
  echo "  ${key} = ${val}"
done

# 7. Rollback
step "7. Rollback podle baseline.json"
"${BIN}" "${COMMON_ARGS[@]}" rollback
for f in "${DROPINS[@]}"; do
  assert_file_absent "${f}"
done

echo "--- Vybrané runtime hodnoty po rollback ---"
for key in kernel.kptr_restrict kernel.split_lock_mitigate vm.max_map_count; do
  val="$(sysctl -n "${key}" 2>/dev/null || echo "<nedostupné>")"
  echo "  ${key} = ${val}"
done

# 8. Reset (a ověření opakovaného běhu)
step "8. Reset do výchozího stavu distribuce"
"${BIN}" "${COMMON_ARGS[@]}" reset
for f in "${DROPINS[@]}"; do
  assert_file_absent "${f}"
done

echo
echo "========================================"
echo "Výsledek smoke testu: ${PASS_COUNT} OK, ${FAIL_COUNT} FAIL"
echo "========================================"

if [[ "${FAIL_COUNT}" -gt 0 ]]; then
  exit 1
fi
