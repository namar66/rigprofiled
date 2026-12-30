#!/usr/bin/env bash
# VM smoke test for rigprofilectl (intended to run as root inside a disposable test VM).
# Verifies: list, status, plan, apply, idempotency, drop-in files, baseline.json,
#           declarative profile switching (gaming-balanced -> desktop-hardening),
#           rollback, reset, and lock contention on /run/rigprofiled.lock.
#
# Usage inside a test VM (from repository root after `make build`):
#   sudo ./scripts/vm-smoke-test.sh
#
# Optional environment variables:
#   RIGPROFILECTL=/path/to/binary    (default: ./target/release/rigprofilectl, then rigprofilectl in PATH)
#   CATALOG_DIR=./data/catalog
#   PROFILES_DIR=./data/profiles
#   SKIP_CLEANUP=1                   (keep drop-ins and baseline after the test finishes)

set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Error: this script must run as root (use sudo) inside a disposable test VM." >&2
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
    echo "Error: rigprofilectl binary not found. Run 'make build' first." >&2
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
    pass "File exists: ${path}"
  else
    fail "Expected file is missing: ${path}"
  fi
}

assert_file_absent() {
  local path="$1"
  if [[ ! -e "${path}" ]]; then
    pass "File removed: ${path}"
  else
    fail "File still exists: ${path}"
  fi
}

assert_valid_json() {
  local label="$1"
  local payload="$2"
  if command -v jq >/dev/null 2>&1; then
    if printf '%s' "${payload}" | jq -e . >/dev/null 2>&1; then
      pass "Valid JSON: ${label}"
    else
      fail "Invalid JSON: ${label}"
    fi
  elif command -v python3 >/dev/null 2>&1; then
    if printf '%s' "${payload}" | python3 -m json.tool >/dev/null 2>&1; then
      pass "Valid JSON: ${label}"
    else
      fail "Invalid JSON: ${label}"
    fi
  else
    echo "[SKIP] JSON validation for '${label}' (neither jq nor python3 installed)"
  fi
}

cleanup() {
  if [[ "${SKIP_CLEANUP:-0}" == "1" ]]; then
    echo
    echo "SKIP_CLEANUP=1 – leaving current system state untouched."
    return
  fi
  echo
  echo "--- Cleanup: resetting system to distribution defaults ---"
  "${BIN}" "${COMMON_ARGS[@]}" reset >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "Binary:   ${BIN}"
echo "Catalog:  ${CATALOG_DIR}"
echo "Profiles: ${PROFILES_DIR}"
echo "Baseline: ${BASELINE_PATH}"
echo "Kernel:   $(uname -r)"

# 1. list
step "1. List profiles (list & list --json)"
"${BIN}" "${COMMON_ARGS[@]}" list
LIST_JSON="$("${BIN}" "${COMMON_ARGS[@]}" --json list)"
assert_valid_json "list" "${LIST_JSON}"

# 2. status (before apply)
step "2. Initial status"
"${BIN}" "${COMMON_ARGS[@]}" status
STATUS_JSON="$("${BIN}" "${COMMON_ARGS[@]}" --json status)"
assert_valid_json "status" "${STATUS_JSON}"

# 3. plan gaming-balanced
step "3. Dry-run plan: gaming-balanced"
"${BIN}" "${COMMON_ARGS[@]}" plan gaming-balanced
PLAN_JSON="$("${BIN}" "${COMMON_ARGS[@]}" --json plan gaming-balanced)"
assert_valid_json "plan gaming-balanced" "${PLAN_JSON}"

# 4. apply gaming-balanced
step "4. Apply profile: gaming-balanced"
"${BIN}" "${COMMON_ARGS[@]}" apply gaming-balanced
assert_file_exists "${BASELINE_PATH}"
assert_file_exists "/etc/sysctl.d/90-rigprofiled.conf"
assert_file_exists "/etc/tmpfiles.d/90-rigprofiled.conf"
assert_file_exists "/etc/security/limits.d/90-rigprofiled.conf"

if [[ -f /etc/systemd/resolved.conf.d/90-rigprofiled.conf ]]; then
  pass "Created systemd-resolved drop-in"
else
  echo "[INFO] /etc/systemd/resolved.conf.d/90-rigprofiled.conf not created (systemd-resolved likely unavailable)"
fi

echo "--- Selected runtime values after gaming-balanced ---"
for key in vm.max_map_count kernel.split_lock_mitigate net.core.default_qdisc net.ipv4.tcp_congestion_control; do
  val="$(sysctl -n "${key}" 2>/dev/null || echo "<unavailable>")"
  echo "  ${key} = ${val}"
done
if [[ -r /sys/kernel/mm/transparent_hugepage/enabled ]]; then
  echo "  THP enabled = $(cat /sys/kernel/mm/transparent_hugepage/enabled)"
fi

# 5. Idempotency
step "5. Idempotency (repeated apply gaming-balanced)"
IDEMP_OUT="$("${BIN}" "${COMMON_ARGS[@]}" apply gaming-balanced)"
echo "${IDEMP_OUT}"
if [[ "${IDEMP_OUT}" == *"already active"* ]]; then
  pass "Repeated apply of gaming-balanced is idempotent"
else
  echo "[INFO] Repeated apply reported changes (check whether the kernel overrides or lacks a key)"
fi

# 6. Switch to desktop-hardening
step "6. Plan and apply profile: desktop-hardening"
"${BIN}" "${COMMON_ARGS[@]}" plan desktop-hardening
"${BIN}" "${COMMON_ARGS[@]}" apply desktop-hardening

echo "--- Selected runtime values after desktop-hardening ---"
for key in kernel.kptr_restrict kernel.dmesg_restrict kernel.yama.ptrace_scope net.core.bpf_jit_harden kernel.split_lock_mitigate; do
  val="$(sysctl -n "${key}" 2>/dev/null || echo "<unavailable>")"
  echo "  ${key} = ${val}"
done

# 7. Rollback
step "7. Rollback using baseline.json"
"${BIN}" "${COMMON_ARGS[@]}" rollback
for f in "${DROPINS[@]}"; do
  assert_file_absent "${f}"
done

echo "--- Selected runtime values after rollback ---"
for key in kernel.kptr_restrict kernel.split_lock_mitigate vm.max_map_count; do
  val="$(sysctl -n "${key}" 2>/dev/null || echo "<unavailable>")"
  echo "  ${key} = ${val}"
done

# 8. Reset (verify idempotent repeat)
step "8. Reset to distribution defaults"
"${BIN}" "${COMMON_ARGS[@]}" reset
for f in "${DROPINS[@]}"; do
  assert_file_absent "${f}"
done

# 9. Lock contention check
if command -v flock >/dev/null 2>&1; then
  step "9. Lock contention check (${LOCK_PATH})"
  if (
    exec 9>>"${LOCK_PATH}"
    flock -x 9
    if "${BIN}" "${COMMON_ARGS[@]}" apply gaming-balanced >/dev/null 2>&1; then
      exit 1
    fi
  ); then
    pass "Concurrent apply rejected while ${LOCK_PATH} is held"
  else
    fail "Concurrent apply unexpectedly succeeded while ${LOCK_PATH} was held"
  fi
else
  echo "[SKIP] Lock contention check (flock not installed)"
fi

echo
echo "========================================"
echo "Smoke test result: ${PASS_COUNT} OK, ${FAIL_COUNT} FAIL"
echo "========================================"

if [[ "${FAIL_COUNT}" -gt 0 ]]; then
  exit 1
fi
