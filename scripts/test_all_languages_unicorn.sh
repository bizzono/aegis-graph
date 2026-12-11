#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# Aegis-Graph Post-Step: Exhaustive Multi-Language & Unicorn Edge-Case Suite
# =============================================================================
# Compiles, shatters, encrypts, executes via mTLS JIT leases, and runs
# CA-gated AI recovery across ALL 6 compiled languages:
#   1. Rust       (examples/rust_vault/src/lib.rs -> rustc wasm32-unknown-unknown)
#   2. C          (examples/c_scoring/scoring.c   -> LLVM clang --target=wasm32)
#   3. C++        (examples/cpp_cipher/cipher.cpp -> LLVM clang++ --target=wasm32)
#   4. Go         (examples/go_pricing/main.go    -> TinyGo or Go go/ast Wasm)
#   5. Python     (examples/py_policy/policy_eval.py -> Python AST-to-Wasm)
#   6. TypeScript (examples/ts_risk/risk_engine.ts   -> asc or TS-to-Wasm)
#
# Validates 45+ unicorn/corner/boundary cases (zeros, negatives, INT32_MIN/MAX,
# exact tier thresholds, clamp saturation, multi-round encrypted-edge loops,
# early returns, and multi-hop call chains) against exact 32-bit Wasm oracles,
# plus Zero-Local-Secrets and CA-gated AI recovery verification for EVERY target!
# =============================================================================

export PATH="$HOME/.cargo/bin:/opt/homebrew/opt/llvm/bin:/opt/homebrew/opt/lld/bin:$PATH"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

WORK_DIR="$ROOT_DIR/.aegis_demo_state/unicorn_suite"
rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR/ca_state" "$WORK_DIR/certs" "$WORK_DIR/bundles" "$WORK_DIR/recovered"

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

PORT="${AEGIS_UNICORN_PORT:-18444}"
CA_URL="https://127.0.0.1:${PORT}"
POLICY_FILE="$WORK_DIR/unicorn.policy.toml"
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
state_dir = "${WORK_DIR}/ca_state"
audit_log_path = "${WORK_DIR}/ca_state/audit.jsonl"
crl_path = "${WORK_DIR}/ca_state/ca.crl.pem"
revoked_db_path = "${WORK_DIR}/ca_state/revoked.json"
require_mtls = true

[ca_provider]
backend = "builtin"
ca_common_name = "Aegis-Graph Unicorn Test CA"
ca_organization = "Aegis Verification"
ca_cert_path = "${WORK_DIR}/ca_state/ca.crt.pem"
ca_key_path = "${WORK_DIR}/ca_state/ca.key.pem"
server_cert_path = "${WORK_DIR}/ca_state/server.crt.pem"
server_key_path = "${WORK_DIR}/ca_state/server.key.pem"

[policy]
enforce_revocation_check = true
strict_scope_separation = true
lease_ttl_seconds = 30
max_unwraps_per_minute = 5000
max_unwraps_per_session = 10000
max_attestation_clock_skew_seconds = 300
valid_from = "2024-01-01T00:00:00Z"
valid_until = "2030-12-31T23:59:59Z"
allowed_binary_hashes = []
allowed_host_fingerprints = ["*"]
rotation_allowed_roles = ["auditor", "admin"]
revocation_allowed_roles = ["auditor", "admin"]
EOF

echo ""
echo "============================================================================="
echo "  POST-STEP: MULTI-LANGUAGE + UNICORN EDGE-CASE VERIFICATION (ALL 6 TARGETS)"
echo "============================================================================="

"$AEGIS" ca-server --policy "$POLICY_FILE" > "$WORK_DIR/ca_server.log" 2>&1 &
CA_PID=$!

for i in $(seq 1 40); do
  if [[ -f "$WORK_DIR/ca_state/ca.crt.pem" ]]; then
    if curl -s --cacert "$WORK_DIR/ca_state/ca.crt.pem" "${CA_URL}/v1/health" | grep -q '"status":"ok"'; then
      break
    fi
  fi
  sleep 0.25
done

"$AEGIS" issue-cert --policy "$POLICY_FILE" --role runtime --cn "unicorn-runner" \
  --out-cert "$WORK_DIR/certs/runtime.crt.pem" --out-key "$WORK_DIR/certs/runtime.key.pem" > /dev/null
"$AEGIS" issue-cert --policy "$POLICY_FILE" --role auditor --cn "unicorn-auditor" \
  --out-cert "$WORK_DIR/certs/auditor.crt.pem" --out-key "$WORK_DIR/certs/auditor.key.pem" > /dev/null

# Run Python-driven orchestrator for crisp exact oracle checks across all 6 languages & 45+ unicorn cases.
"$PY_BIN" - "$AEGIS" "$ROOT_DIR" "$WORK_DIR" "$CA_URL" <<'PYEOF'
import json
import subprocess
import sys
from pathlib import Path

aegis_bin = sys.argv[1]
root_dir = Path(sys.argv[2])
work_dir = Path(sys.argv[3])
ca_url = sys.argv[4]

ca_cert = work_dir / "ca_state/ca.crt.pem"
rt_cert = work_dir / "certs/runtime.crt.pem"
rt_key = work_dir / "certs/runtime.key.pem"
aud_cert = work_dir / "certs/auditor.crt.pem"
aud_key = work_dir / "certs/auditor.key.pem"


# Exact 32-bit WebAssembly signed/unsigned integer semantics
def i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x >= 0x80000000 else x


def u32(x: int) -> int:
    return x & 0xFFFFFFFF


def div_s(a: int, b: int) -> int:
    a, b = i32(a), i32(b)
    q = abs(a) // abs(b)
    return i32(-q if (a < 0) ^ (b < 0) else q)


def rem_s(a: int, b: int) -> int:
    a, b = i32(a), i32(b)
    r = abs(a) % abs(b)
    return i32(-r if a < 0 else r)


# ---- Ground-Truth Oracles matching each language's exact compiled Wasm logic ----
def oracle_rust_evaluate(amount: int, risk_bps: int) -> int:
    if amount <= 0 or risk_bps < 0 or risk_bps > 10000:
        return -1
    mult = 125 if amount >= 50000 else (112 if amount >= 10000 else 100)
    gross = div_s(i32(amount * mult), 100)
    keep = i32(10000 - risk_bps)
    net = div_s(i32(gross * keep), 10000)
    x = i32(i32(net ^ i32(risk_bps * 31)) + 17)
    tag = rem_s(x & 0x0FFF, 97)
    return i32(net + tag)


def oracle_rust_batch(a: int, b: int, risk_bps: int) -> int:
    s1 = oracle_rust_evaluate(a, risk_bps)
    s2 = oracle_rust_evaluate(b, risk_bps)
    base = i32(s1 + s2)
    salt = i32(a ^ b)
    x = i32(i32(base ^ i32(salt * 31)) + 17)
    return rem_s(x & 0x0FFF, 97)


def oracle_c_scoring(amount: int, tx_count: int) -> int:
    norm = 0 if amount < 0 else (1000000 if amount > 1000000 else amount)
    pen = 0 if tx_count <= 3 else i32((tx_count - 3) * 145)
    base = i32(div_s(norm, 10) - pen)
    if base < 0:
        base = 0
    mixed = i32(i32(base ^ i32(tx_count * 17)) + 29)
    fold = rem_s(mixed & 0x7FF, 89)
    return i32(base + fold)


def oracle_cpp_seal(payload: int, key: int, rounds: int) -> int:
    r = 1 if rounds < 1 else (8 if rounds > 8 else rounds)
    state = i32(payload ^ key)
    for idx in range(r):
        u = u32(state)
        k = u32(u32(key) + u32(idx * 2654435761))
        rot = u32((u << 5) | (u >> 27))
        mixed = u32((rot ^ k) + (u >> 3))
        state = i32(mixed & 0x7FFFFFFF)
    diff = i32(state ^ i32(payload * 37))
    if diff < 0:
        diff = i32(-(diff + 1))
    return i32(rem_s(diff, 9973) + 1)


def oracle_go_quote(units: int, unit_price: int, spread_bps: int) -> int:
    if units <= 0 or unit_price <= 0:
        return -1
    notional = i32(units * unit_price)
    spread = 0 if spread_bps < 0 else div_s(i32(notional * spread_bps), 10000)
    rebate = 250 if notional >= 100000 else (100 if notional >= 25000 else 25)
    net = i32(i32(notional + spread) - rebate)
    mixed = i32(i32(net ^ i32(spread_bps * 19)) + 7)
    if mixed < 0:
        mixed = i32(0 - mixed)
    tag = rem_s(mixed, 61)
    return i32(net + tag)


def oracle_py_policy(base_points: int, tier: int, penalty: int) -> int:
    raw = i32(base_points - penalty)
    clamped = 0 if raw < 0 else (10000 if raw > 10000 else raw)
    bonus = 250 if tier >= 3 else (100 if tier == 2 else 0)
    subtotal = i32(clamped + bonus)
    mixed = i32(i32(subtotal ^ i32(tier * 23)) + 19)
    digest = rem_s(mixed & 1023, 83)
    return i32(subtotal + digest)


def oracle_ts_risk(exposure: int, vol_index: int) -> int:
    clamped = 0 if exposure < 0 else (500000 if exposure > 500000 else exposure)
    weight = 150 if vol_index >= 80 else (120 if vol_index >= 40 else 100)
    weighted = div_s(i32(clamped * weight), 100)
    tag = rem_s(i32(i32(weighted ^ i32(vol_index * 13)) + 11), 73)
    return i32(weighted + tag)


TARGETS = [
    {
        "lang": "Rust",
        "source": root_dir / "examples/rust_vault/src/lib.rs",
        "bundle": work_dir / "bundles/rust_vault.aegis",
        "secret_canary": "evaluate_vault_score",
        "lift_lang": "rust",
        "cases": [
            ("zero_deposit_reject", "evaluate_vault_score", [0, 100], oracle_rust_evaluate(0, 100)),
            ("negative_deposit_reject", "evaluate_vault_score", [-99999, 500], oracle_rust_evaluate(-99999, 500)),
            ("negative_bps_reject", "evaluate_vault_score", [25000, -1], oracle_rust_evaluate(25000, -1)),
            ("bps_over_10000_reject", "evaluate_vault_score", [25000, 10001], oracle_rust_evaluate(25000, 10001)),
            ("min_valid_unit", "evaluate_vault_score", [1, 0], oracle_rust_evaluate(1, 0)),
            ("tier_edge_9999_full_haircut", "evaluate_vault_score", [9999, 10000], oracle_rust_evaluate(9999, 10000)),
            ("exact_mid_tier_10000", "evaluate_vault_score", [10000, 0], oracle_rust_evaluate(10000, 0)),
            ("exact_top_tier_50000", "evaluate_vault_score", [50000, 1], oracle_rust_evaluate(50000, 1)),
            ("high_value_9999bps", "evaluate_vault_score", [1000000, 9999], oracle_rust_evaluate(1000000, 9999)),
            ("batch_mixed_invalid_valid", "compute_batch_audit", [-500, 75000, 250], oracle_rust_batch(-500, 75000, 250)),
            ("batch_dual_valid_deep_graph", "compute_batch_audit", [123456, 654321, 777], oracle_rust_batch(123456, 654321, 777)),
        ],
    },
    {
        "lang": "C",
        "source": root_dir / "examples/c_scoring/scoring.c",
        "bundle": work_dir / "bundles/c_scoring.aegis",
        "secret_canary": "score_transaction",
        "lift_lang": "c",
        "cases": [
            ("all_zeros", "score_transaction", [0, 0], oracle_c_scoring(0, 0)),
            ("negative_amount_clamped", "score_transaction", [-50000, 2], oracle_c_scoring(-50000, 2)),
            ("huge_amount_clamped_1m", "score_transaction", [99999999, 1], oracle_c_scoring(99999999, 1)),
            ("exact_tx_threshold_3", "score_transaction", [1000, 3], oracle_c_scoring(1000, 3)),
            ("tx_4_triggers_floor_0", "score_transaction", [1000, 4], oracle_c_scoring(1000, 4)),
            ("extreme_velocity_spike", "score_transaction", [50000, 100], oracle_c_scoring(50000, 100)),
            ("negative_tx_count", "score_transaction", [42000, -7], oracle_c_scoring(42000, -7)),
            ("normal_high_volume", "score_transaction", [250000, 5], oracle_c_scoring(250000, 5)),
        ],
    },
    {
        "lang": "C++",
        "source": root_dir / "examples/cpp_cipher/cipher.cpp",
        "bundle": work_dir / "bundles/cpp_cipher.aegis",
        "secret_canary": "seal_token",
        "lift_lang": "c",
        "cases": [
            ("zero_rounds_clamped_1", "seal_token", [0, 0, 0], oracle_cpp_seal(0, 0, 0)),
            ("negative_rounds_clamped_1", "seal_token", [0, 0, -42], oracle_cpp_seal(0, 0, -42)),
            ("max_rounds_8_loop_edges", "seal_token", [12345, 67890, 999], oracle_cpp_seal(12345, 67890, 999)),
            ("int32_min_neg1_bitflip", "seal_token", [-2147483648, -1, 4], oracle_cpp_seal(-2147483648, -1, 4)),
            ("int32_max_self_cancel", "seal_token", [2147483647, 2147483647, 5], oracle_cpp_seal(2147483647, 2147483647, 5)),
            ("signed_neg_payload_pos_key", "seal_token", [-123456789, 987654321, 3], oracle_cpp_seal(-123456789, 987654321, 3)),
            ("single_round_identity", "seal_token", [1, 0, 1], oracle_cpp_seal(1, 0, 1)),
        ],
    },
    {
        "lang": "Go",
        "source": root_dir / "examples/go_pricing/main.go",
        "bundle": work_dir / "bundles/go_pricing.aegis",
        "secret_canary": "quote_price",
        "lift_lang": "rust",
        "cases": [
            ("zero_units_reject", "quote_price", [0, 500, 25], oracle_go_quote(0, 500, 25)),
            ("neg_units_reject", "quote_price", [-10, 500, 25], oracle_go_quote(-10, 500, 25)),
            ("neg_price_reject", "quote_price", [100, -5, 25], oracle_go_quote(100, -5, 25)),
            ("neg_spread_clamped_0", "quote_price", [100, 50, -500], oracle_go_quote(100, 50, -500)),
            ("below_mid_rebate_24950", "quote_price", [499, 50, 0], oracle_go_quote(499, 50, 0)),
            ("exact_mid_rebate_25000", "quote_price", [500, 50, 0], oracle_go_quote(500, 50, 0)),
            ("exact_top_rebate_100000", "quote_price", [1000, 100, 150], oracle_go_quote(1000, 100, 150)),
            ("extreme_spread_9999bps", "quote_price", [2000, 250, 9999], oracle_go_quote(2000, 250, 9999)),
        ],
    },
    {
        "lang": "Python",
        "source": root_dir / "examples/py_policy/policy_eval.py",
        "bundle": work_dir / "bundles/py_policy.aegis",
        "secret_canary": "evaluate_policy",
        "lift_lang": "python",
        "cases": [
            ("all_zeros", "evaluate_policy", [0, 0, 0], oracle_py_policy(0, 0, 0)),
            ("penalty_exceeds_base", "evaluate_policy", [500, 1, 99999], oracle_py_policy(500, 1, 99999)),
            ("above_max_10000_tier3", "evaluate_policy", [50000, 3, 0], oracle_py_policy(50000, 3, 0)),
            ("exact_10000_tier2", "evaluate_policy", [10000, 2, 0], oracle_py_policy(10000, 2, 0)),
            ("all_negative_inputs", "evaluate_policy", [-5000, -3, -100], oracle_py_policy(-5000, -3, -100)),
            ("extreme_tier_99", "evaluate_policy", [7777, 99, 1234], oracle_py_policy(7777, 99, 1234)),
            ("negative_penalty_boost", "evaluate_policy", [9500, 1, -1000], oracle_py_policy(9500, 1, -1000)),
        ],
    },
    {
        "lang": "TypeScript",
        "source": root_dir / "examples/ts_risk/risk_engine.ts",
        "bundle": work_dir / "bundles/ts_risk.aegis",
        "secret_canary": "compute_risk_score",
        "lift_lang": "typescript",
        "cases": [
            ("all_zeros", "compute_risk_score", [0, 0], oracle_ts_risk(0, 0)),
            ("neg_exposure_clamped_0", "compute_risk_score", [-999999, 90], oracle_ts_risk(-999999, 90)),
            ("huge_exposure_clamped_500k", "compute_risk_score", [9999999, 80], oracle_ts_risk(9999999, 80)),
            ("vol_39_below_threshold", "compute_risk_score", [10000, 39], oracle_ts_risk(10000, 39)),
            ("vol_40_exact_threshold", "compute_risk_score", [10000, 40], oracle_ts_risk(10000, 40)),
            ("vol_79_below_high", "compute_risk_score", [10000, 79], oracle_ts_risk(10000, 79)),
            ("neg_volatility_signed_rem", "compute_risk_score", [10000, -50], oracle_ts_risk(10000, -50)),
        ],
    },
]

total_cases = 0
total_langs = 0

for t in TARGETS:
    lang = t["lang"]
    print(f"\n--- [{lang}] Compiling, Shattering & Protecting {t['source'].relative_to(root_dir)} ---")
    res = subprocess.run(
        [
            aegis_bin,
            "protect",
            "--input",
            str(t["source"]),
            "--output",
            str(t["bundle"]),
            "--ca-cert",
            str(ca_cert),
        ],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        print(f"FAIL [{lang}] protect failed:\n{res.stdout}\n{res.stderr}", file=sys.stderr)
        sys.exit(1)

    bundle_raw = t["bundle"].read_text(encoding="utf-8")
    if t["secret_canary"] in bundle_raw:
        print(f"FAIL [{lang}] Zero-Local-Secrets violation: canary '{t['secret_canary']}' found in plaintext!", file=sys.stderr)
        sys.exit(1)

    bundle_json = json.loads(bundle_raw)
    fn_cnt = len(bundle_json["encrypted_functions"])
    edge_cnt = len(bundle_json["encrypted_edges"])
    sig_cnt = len(bundle_json["encrypted_signatures"])
    print(f"  Protected OK | layers: {fn_cnt} fns, {edge_cnt} edges, {sig_cnt} sigs | zero_local_secrets=true")

    # Execute every unicorn case via mTLS JIT runtime
    for case_name, func_name, args_list, expected in t["cases"]:
        args_str = ",".join(str(a) for a in args_list)
        run_res = subprocess.run(
            [
                aegis_bin,
                "run",
                "--bundle",
                str(t["bundle"]),
                "--func",
                func_name,
                "--args",
                args_str,
                "--ca-url",
                ca_url,
                "--ca-cert",
                str(ca_cert),
                "--client-cert",
                str(rt_cert),
                "--client-key",
                str(rt_key),
            ],
            capture_output=True,
            text=True,
        )
        if run_res.returncode != 0:
            print(f"FAIL [{lang}:{case_name}] aegis run failed:\n{run_res.stdout}\n{run_res.stderr}", file=sys.stderr)
            sys.exit(1)

        got_val = None
        leased_fns = leased_edges = "?"
        for line in run_res.stdout.splitlines():
            if line.strip().startswith("result"):
                raw = line.split(":", 1)[1].strip()
                got_val = int(json.loads(raw)[0])
            elif line.strip().startswith("functions_leased"):
                leased_fns = line.split(":", 1)[1].strip()
            elif line.strip().startswith("edges_leased"):
                leased_edges = line.split(":", 1)[1].strip()

        if got_val != expected:
            print(
                f"FAIL [{lang}:{case_name}] {func_name}({args_str}): got={got_val}, expected={expected}",
                file=sys.stderr,
            )
            sys.exit(1)
        total_cases += 1
        print(
            f"  [PASS] {case_name:28s} | {func_name}({args_str}) == {got_val} "
            f"(leased {leased_fns} fns, {leased_edges} edges)"
        )

    # Run CA-gated AI Recovery for EVERY language and confirm 100% deterministic relinking + digest match
    rec_dir = work_dir / "recovered" / lang.lower().replace("+", "p")
    rec_res = subprocess.run(
        [
            aegis_bin,
            "recover",
            "--bundle",
            str(t["bundle"]),
            "--output-dir",
            str(rec_dir),
            "--ca-url",
            ca_url,
            "--ca-cert",
            str(ca_cert),
            "--client-cert",
            str(aud_cert),
            "--client-key",
            str(aud_key),
            "--target-lang",
            t["lift_lang"],
        ],
        capture_output=True,
        text=True,
    )
    if rec_res.returncode != 0:
        print(f"FAIL [{lang}] CA-gated AI recovery failed:\n{rec_res.stdout}\n{rec_res.stderr}", file=sys.stderr)
        sys.exit(1)

    topo = json.loads((rec_dir / "relinked_topology.json").read_text(encoding="utf-8"))
    ver = topo["verification"]
    if not ver["edges_relinked_100pct"] or not ver["structural_digest_verified"]:
        print(f"FAIL [{lang}] Recovery verification failed: {ver}", file=sys.stderr)
        sys.exit(1)

    print(
        f"  [AI RECOVERY PASS] {ver['total_functions']} fns, {ver['total_edges']} edges "
        f"(100% relinked, GNN conf={ver['mean_gnn_edge_confidence']}, digest_match=True)"
    )
    total_langs += 1

print("")
print("=============================================================================")
print(f"  ALL {total_langs} COMPILED LANGUAGES PASSED {total_cases} UNICORN CASES + AI RECOVERY")
print("=============================================================================")
PYEOF
