#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# Aegis-Graph v2 Breakthrough — Adversarial Red-Team & Capability Benchmark
# =============================================================================
# Runs a live strict-TEE + Polymorphic + Crown-Jewel Enclave CA server and
# executes `ai_engine/red_team_eval.py` across:
#   - Unprotected Stripped Rust Wasm (baseline)
#   - Aegis-Graph v1 (3-layer shattered)
#   - Aegis-Graph v2 Breakthrough (Crown-Jewel Enclave + TEE Sealed + Polymorphic)
#   - C++ `call_indirect` Virtual Dispatch Table (with Crown-Jewel strategy)
#   - C++ 8-Round Feistel Hot Loop (zero-cache vs bounded 2-slot TTL cache)
#   - WASI Preview 1 `fd_write` Confidential Audit Reporter
# =============================================================================

export PATH="$HOME/.cargo/bin:/opt/homebrew/opt/llvm/bin:/opt/homebrew/opt/lld/bin:$PATH"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

BENCH_DIR="$ROOT_DIR/.aegis_demo_state/breakthrough_bench"
rm -rf "$BENCH_DIR"
mkdir -p "$BENCH_DIR/ca_state" "$BENCH_DIR/certs" "$BENCH_DIR/bundles" "$BENCH_DIR/report"

if [[ -x "$ROOT_DIR/target/release/aegis" ]]; then
  AEGIS="$ROOT_DIR/target/release/aegis"
elif [[ -x "$ROOT_DIR/target/debug/aegis" ]]; then
  AEGIS="$ROOT_DIR/target/debug/aegis"
else
  cargo build --release
  AEGIS="$ROOT_DIR/target/release/aegis"
fi
PY_BIN="$ROOT_DIR/.venv/bin/python"
if [[ ! -x "$PY_BIN" ]]; then
  PY_BIN="python3"
fi

PORT="${AEGIS_BENCH_PORT:-18445}"
CA_URL="https://127.0.0.1:${PORT}"
POLICY_FILE="$BENCH_DIR/breakthrough.policy.toml"
CA_PID=""

cleanup() {
  if [[ -n "${CA_PID}" ]] && kill -0 "${CA_PID}" 2>/dev/null; then
    kill "${CA_PID}" 2>/dev/null || true
    wait "${CA_PID}" 2>/dev/null || true
  fi
}
trap cleanup EXIT

cat > "$POLICY_FILE" <<EOF
[server]
bind_addr = "127.0.0.1:${PORT}"
state_dir = "${BENCH_DIR}/ca_state"
audit_log_path = "${BENCH_DIR}/ca_state/audit.jsonl"
crl_path = "${BENCH_DIR}/ca_state/ca.crl.pem"
revoked_db_path = "${BENCH_DIR}/ca_state/revoked.json"
require_mtls = true

[ca_provider]
backend = "builtin"
ca_common_name = "Aegis-Graph v2 Enclave Root CA"
ca_organization = "Aegis Security Breakthrough"
ca_cert_path = "${BENCH_DIR}/ca_state/ca.crt.pem"
ca_key_path = "${BENCH_DIR}/ca_state/ca.key.pem"
server_cert_path = "${BENCH_DIR}/ca_state/server.crt.pem"
server_key_path = "${BENCH_DIR}/ca_state/server.key.pem"

[policy]
enforce_revocation_check = true
strict_scope_separation = true
lease_ttl_seconds = 30
max_unwraps_per_minute = 2000
max_unwraps_per_session = 5000
max_attestation_clock_skew_seconds = 300
valid_from = "2024-01-01T00:00:00Z"
valid_until = "2030-12-31T23:59:59Z"
allowed_binary_hashes = []
allowed_host_fingerprints = ["*"]
rotation_allowed_roles = ["auditor", "admin"]
revocation_allowed_roles = ["auditor", "admin"]

[enclave]
vault_dir = "${BENCH_DIR}/ca_state/enclave_vault"
fuel_budget = 2000000

[tee]
require_tee_attestation = true
require_ephemeral_seal = true
deny_debugger = true
require_core_dumps_disabled = true
allowed_measurements = ["*"]

[polymorph]
enable_per_lease_polymorphism = true
EOF

"$AEGIS" ca-server --policy "$POLICY_FILE" > "$BENCH_DIR/ca_server.log" 2>&1 &
CA_PID=$!

for i in $(seq 1 40); do
  if [[ -f "$BENCH_DIR/ca_state/ca.crt.pem" ]]; then
    if curl -s --cacert "$BENCH_DIR/ca_state/ca.crt.pem" "${CA_URL}/v1/health" | grep -q '"enclave_ready":true'; then
      break
    fi
  fi
  sleep 0.25
done

"$AEGIS" issue-cert --policy "$POLICY_FILE" --role runtime --cn "bench-enclave-runner" \
  --out-cert "$BENCH_DIR/certs/runtime.crt.pem" --out-key "$BENCH_DIR/certs/runtime.key.pem" > /dev/null
"$AEGIS" issue-cert --policy "$POLICY_FILE" --role auditor --cn "bench-secops-auditor" \
  --out-cert "$BENCH_DIR/certs/auditor.crt.pem" --out-key "$BENCH_DIR/certs/auditor.key.pem" > /dev/null

# 1. Compile raw stripped Rust Wasm baseline
rustc --crate-type=cdylib --target=wasm32-unknown-unknown -C opt-level=2 -C strip=symbols \
  "$ROOT_DIR/examples/rust_vault/src/lib.rs" -o "$BENCH_DIR/bundles/rust_stripped.wasm"

# 2. Protect Aegis-Graph v1 (all client-leased)
"$AEGIS" protect \
  --input "$BENCH_DIR/bundles/rust_stripped.wasm" \
  --output "$BENCH_DIR/bundles/rust_v1.aegis" \
  --ca-cert "$BENCH_DIR/ca_state/ca.crt.pem" > /dev/null

# 3. Protect Aegis-Graph v2 Breakthrough (auto-promote 2 IP-dense Crown Jewels -> live CA Enclave Vault!)
"$AEGIS" protect \
  --input "$BENCH_DIR/bundles/rust_stripped.wasm" \
  --output "$BENCH_DIR/bundles/rust_v2_enclave.aegis" \
  --ca-cert "$BENCH_DIR/ca_state/ca.crt.pem" \
  --auto-crown-jewels 2 \
  --ca-url "$CA_URL" \
  --client-cert "$BENCH_DIR/certs/auditor.crt.pem" \
  --client-key "$BENCH_DIR/certs/auditor.key.pem"

# 4. Protect C++ `call_indirect` vtable dispatch engine (with 1 Crown-Jewel strategy in CA Enclave!)
"$AEGIS" protect \
  --input "$ROOT_DIR/examples/cpp_vtable/dispatch_engine.cpp" \
  --output "$BENCH_DIR/bundles/cpp_vtable.aegis" \
  --ca-cert "$BENCH_DIR/ca_state/ca.crt.pem" \
  --auto-crown-jewels 1 \
  --ca-url "$CA_URL" \
  --client-cert "$BENCH_DIR/certs/auditor.crt.pem" \
  --client-key "$BENCH_DIR/certs/auditor.key.pem"

# 5. Protect C++ 8-round Feistel loop target for hot-loop bounded cache speedup test
"$AEGIS" protect \
  --input "$ROOT_DIR/examples/cpp_cipher/cipher.cpp" \
  --output "$BENCH_DIR/bundles/cpp_loop.aegis" \
  --ca-cert "$BENCH_DIR/ca_state/ca.crt.pem" > /dev/null

# 6. Protect & run WASI Preview 1 `fd_write` Confidential Audit Reporter
"$AEGIS" protect \
  --input "$ROOT_DIR/examples/wasi_demo/audit_reporter.wat" \
  --output "$BENCH_DIR/bundles/wasi_audit.aegis" \
  --ca-cert "$BENCH_DIR/ca_state/ca.crt.pem" \
  --auto-crown-jewels 1 \
  --ca-url "$CA_URL" \
  --client-cert "$BENCH_DIR/certs/auditor.crt.pem" \
  --client-key "$BENCH_DIR/certs/auditor.key.pem"

echo ""
echo "--- [WASI Preview 1 + Crown Jewel Enclave Live Execution] ---"
"$AEGIS" run \
  --bundle "$BENCH_DIR/bundles/wasi_audit.aegis" \
  --func run_wasi_audit \
  --args "500,17" \
  --ca-url "$CA_URL" \
  --ca-cert "$BENCH_DIR/ca_state/ca.crt.pem" \
  --client-cert "$BENCH_DIR/certs/runtime.crt.pem" \
  --client-key "$BENCH_DIR/certs/runtime.key.pem"

# 7. Run Quantitative Adversarial Red-Team Benchmark
echo ""
"$PY_BIN" "$ROOT_DIR/ai_engine/red_team_eval.py" \
  --aegis-bin "$AEGIS" \
  --raw-wasm "$BENCH_DIR/bundles/rust_stripped.wasm" \
  --aegis-v1 "$BENCH_DIR/bundles/rust_v1.aegis" \
  --aegis-v2 "$BENCH_DIR/bundles/rust_v2_enclave.aegis" \
  --vtable-aegis "$BENCH_DIR/bundles/cpp_vtable.aegis" \
  --loop-aegis "$BENCH_DIR/bundles/cpp_loop.aegis" \
  --ca-url "$CA_URL" \
  --ca-cert "$BENCH_DIR/ca_state/ca.crt.pem" \
  --runtime-cert "$BENCH_DIR/certs/runtime.crt.pem" \
  --runtime-key "$BENCH_DIR/certs/runtime.key.pem" \
  --auditor-cert "$BENCH_DIR/certs/auditor.crt.pem" \
  --auditor-key "$BENCH_DIR/certs/auditor.key.pem" \
  --output-dir "$BENCH_DIR/report"
