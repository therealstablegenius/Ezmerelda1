#!/usr/bin/env bash
# AXIOM0 simulation-only verification runner. Does not qualify or certify a system.
# Run ONLY inside a disposable, offline VM/container with no physical hardware
# interfaces, host credentials, or access to production systems.
set -Eeuo pipefail
umask 077

usage() {
  cat <<'USAGE'
Usage:
  bash AXIOM0-verify.sh --simulation-only PROJECT_ROOT [PYTHON_BRIDGE] [PYTHON_TESTS]

Defaults for this repository: bridge ezmerelda_mission/bridge.py, tests
directory tests, Rust manifest axiom0_kernel/Cargo.toml (+ Cargo.lock).
All paths must stay inside the simulation checkout. Rust dependencies
must be cached before the isolated VM/container is disconnected.
Python tests use the standard-library unittest runner (no downloads).

WARNING: This flag records operator confirmation; it does not create a sandbox.
Do not run on flight hardware, live equipment, or a production network.
USAGE
}
if [[ ${1:-} == "--help" || ${1:-} == "-h" ]]; then usage; exit 0; fi
if [[ ${1:-} != "--simulation-only" || $# -lt 2 || $# -gt 4 ]]; then
  usage >&2
  exit 64
fi
if [[ ! -d "$2" ]]; then printf 'ERROR: project checkout not found.\n' >&2; exit 66; fi
root="$(cd -- "$2" && pwd -P)"
bridge="${3:-ezmerelda_mission/bridge.py}"
tests="${4:-tests}"
manifest="axiom0_kernel/Cargo.toml"
for tool in cargo python3 tee mktemp realpath sha256sum timeout; do
  command -v "$tool" >/dev/null || { printf 'ERROR: Missing tool %s\n' "$tool" >&2; exit 69; }
done
cd -- "$root"
for file in "$manifest" axiom0_kernel/Cargo.lock "$bridge"; do
  [[ -f "$file" && ! -L "$file" ]] || { printf 'ERROR: Missing required file: %s\n' "$file" >&2; exit 66; }
done
[[ -d "$tests" || -f "$tests" ]] || { printf 'ERROR: Python tests unavailable: %s\n' "$tests" >&2; exit 66; }
bridge="$(realpath -- "$bridge")"
tests="$(realpath -- "$tests")"
manifest_path="$(realpath -- "$manifest")"
for path in "$bridge" "$tests" "$manifest_path"; do
  case "$path" in "$root"/*) ;; *) printf 'ERROR: Path outside project: %s\n' "$path" >&2; exit 65 ;; esac
done
report_dir="$(mktemp -d "$root/axiom0-verification.XXXXXXXX")"
summary="$report_dir/summary.txt"
export CARGO_NET_OFFLINE=true
export PYTHONPYCACHEPREFIX="$report_dir/pycache"
export CARGO_TARGET_DIR="$report_dir/rust-target"
# Scrub credential-shaped environment variables: verification needs none.
while IFS='=' read -r name _; do
  case "$name" in *KEY*|*TOKEN*|*SECRET*|*CREDENTIAL*|*PASSWORD*) unset "$name" ;; esac
done < <(env)

finish() {
  local status=$?
  trap - EXIT
  if ((status == 0)); then
    printf '\nRESULT: All configured checks passed.\n' | tee -a "$summary"
  else
    printf '\nRESULT: Verification stopped with exit code %s.\n' "$status" | tee -a "$summary"
  fi
  printf 'Report: %s\n' "$report_dir"
  exit "$status"
}
trap finish EXIT

printf '%s\n' 'AXIOM0 — SIMULATION VERIFICATION ONLY' "Project: $root" "UTC: $(date -u +%FT%TZ)" \
  'Qualification status: NOT ESTABLISHED' | tee "$summary"
if command -v git >/dev/null && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  { printf 'Commit: '; git rev-parse HEAD || true; printf 'Working tree (tracked files):\n'; git status --short --untracked-files=no; } >>"$summary"
fi
# Source manifest: exactly what was verified, by hash.
find axiom0_kernel/src ezmerelda_mission tests assurance deploy \
  -type f \( -name '*.rs' -o -name '*.py' -o -name '*.js' -o -name '*.md' -o -name '*.toml' \
  -o -name '*.service' -o -name '*.json' \) -print0 \
  | sort -z | xargs -0 sha256sum > "$report_dir/source-sha256.txt"
printf 'Source hashes: %s\n' "$report_dir/source-sha256.txt" | tee -a "$summary"

run() {
  local name="$1"; shift
  local logfile="$report_dir/$name.log"
  printf '\nRUN %s\n' "$name" | tee -a "$summary"
  local rc=0
  timeout 600 "$@" 2>&1 | tee "$logfile" || rc=$?
  if ((rc != 0)); then
    printf 'FAIL %s (exit %s)\n' "$name" "$rc" | tee -a "$summary"
    exit "$rc"
  fi
  printf 'PASS %s\n' "$name" | tee -a "$summary"
}

run rust-version cargo --version
run python-version python3 --version
run rust-format cargo fmt --manifest-path "$manifest_path" --all -- --check
run rust-check cargo check --offline --locked --manifest-path "$manifest_path" --all-targets
run rust-clippy cargo clippy --offline --locked --manifest-path "$manifest_path" --all-targets -- -D warnings
run rust-tests cargo test --offline --locked --manifest-path "$manifest_path" --all-targets
run rust-tests-release cargo test --offline --locked --release --manifest-path "$manifest_path" --all-targets
run bridge-syntax python3 -m py_compile "$bridge"
run python-tests python3 -m unittest discover -s "$tests" -v

printf '\n%s\n' 'Unverified gates: formal proof (Kani harnesses not run), coverage targets, OS isolation on target,' \
  'fault injection beyond unit tests, hardware validation, environment qualification,' \
  'independent review and safety case. Qualification status remains NOT ESTABLISHED.' | tee -a "$summary"
