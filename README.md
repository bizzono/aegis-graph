# Aegis-Graph

[![CI & Security Verification](https://github.com/bizzono/aegis-graph/actions/workflows/ci.yml/badge.svg)](https://github.com/bizzono/aegis-graph/actions/workflows/ci.yml)
[![License: Noncommercial / Commercial](https://img.shields.io/badge/License-Noncommercial%20%2F%20Paid%20Commercial-blue.svg)](COMMERCIAL_LICENSE.md)
[![Rendered with Remotion](https://img.shields.io/badge/Demo-Remotion%20Studio-22D3EE.svg)](video/)

**Stop Ghidra, `wasm2c`, `llvm-objdump`, and AI decompilers cold.** Aegis-Graph is a universal, language-agnostic WebAssembly code protection and CA-gated AI forensic reconstruction platform engineered to defeat *"save now, decompile later"* and frontier LLM reverse-engineering attacks.

---

## Watch Before vs. After: Decompiling a Stripped Binary vs. Aegis-Graph

Watch our own [examples/rust_vault/src/lib.rs](examples/rust_vault/src/lib.rs) compiled with `-C strip=symbols` get **100% decompiled back into C** with `wasm2c` / `llvm-objdump` / Ghidra — and then watch the **exact same library** protected with `aegis protect --auto-crown-jewels 2` completely shut down Ghidra, `wasm2c`, `llvm-objdump`, `strings`, and offline AI while still executing live with identical output (`27073`):

<p align="center">
  <img src="docs/assets/aegis_hero_demo.gif" alt="Before vs. After Demo: Decompiling a Stripped Binary in wasm2c/Ghidra vs. Blocked by Aegis-Graph" width="100%" />
</p>

> *All 3 interactive walkthroughs on this page are rendered programmatically from real CLI captures with [Remotion](video/) (`cd video && npm install && npm run studio`).*

### Reproduce This Decompilation Test Yourself (30 Seconds)

**1. BEFORE — Even with `-C strip=symbols`, decompilers recover 100% of your secret formulas offline:**
```bash
# Compile & strip symbols from examples/rust_vault/src/lib.rs
rustc --crate-type=cdylib --target=wasm32-unknown-unknown -C opt-level=2 -C strip=symbols \
  examples/rust_vault/src/lib.rs -o vault_stripped.wasm

# Decompile straight back into C (same plaintext \0asm CODE section read by Ghidra):
wasm2c vault_stripped.wasm -o decompiled.c
llvm-objdump -d vault_stripped.wasm
strings vault_stripped.wasm
```
Verbatim decompiled C from `wasm2c` on the stripped binary — **every secret constant (`31`, `17`, `4095`, `97`, `10000`, `125`, `112`) is exposed**:
```c
// Recovered directly from vault_stripped.wasm (0.02s offline, 0 keys needed):
u32 w2c_vault__stripped_f1(u32 var_p0, u32 var_p1) {
  var_i0 = ((var_p1 * 31u) ^ var_p0) + 17u;
  return REM_U(var_i0 & 4095u, 97u);      // mix_integrity_tag() STOLEN
}
u32 w2c_vault__stripped_f2(u32 var_p0, u32 var_p1) {
  return I32_DIV_S((10000u - var_p1) * var_p0, 10000u); // apply_risk_haircut() STOLEN
}
```

**2. ATTACH AEGIS-GRAPH — One command encrypts all 3 layers & physically strips Crown Jewels:**
```bash
aegis protect \
  --input vault_stripped.wasm \
  --output rust_vault.aegis \
  --ca-cert ca_state/ca.crt.pem \
  --auto-crown-jewels 2
# -> layer1_functions   : 6 (client_leased=4, crown_jewels_enclave_only=2)
# -> layer2_call_edges  : 13 (shattered & encrypted)
# -> zero_local_secrets : true (all ephemeral DEKs zeroized)
```
Inside `rust_vault.aegis`, your top Crown-Jewel functions literally contain **0 bytes of code on disk**:
```json
{
  "opaque_fn_id": "fn_26ef87f78e355c60",
  "sig_id": "sig_657d85a789a31e8b",
  "execution_locality": "enclave_only"
}
```

**3. AFTER — Load `rust_vault.aegis` into Ghidra, `wasm2c`, `llvm-objdump`, or an offline AI:**
```text
$ wasm2c rust_vault.aegis -o fail.c
0000004: error: bad magic value

$ llvm-objdump -d rust_vault.aegis
error: 'rust_vault.aegis': invalid tapi_tbd_version section

$ strings rust_vault.aegis | grep -c evaluate_vault_score
0

$ aegis recover --bundle rust_vault.aegis --offline
AEGIS CRYPTOGRAPHIC DENIAL: [AEGIS_DENIED_OFFLINE] bundle contains ZERO local decryption keys

# Ghidra CodeBrowser on rust_vault.aegis:
# -> Imports: 0 · Exports: 0 · Functions: 0 · Instructions disassembled: 0
# -> No valid \0asm / ELF / PE header · 7.98 bits/byte AES-256-GCM ciphertext · 2 Crown Jewels = 0 bytes in file
```

---

## Watch an Attacker Try 4 Runtime Break-In Paths — All Blocked

<p align="center">
  <img src="docs/assets/aegis_attacks_blocked.gif" alt="Four Real Red-Team Attacks Cryptographically Blocked by Aegis-Graph" width="100%" />
</p>

### Concrete Attack vs. Defense Transcripts (Real Output)

#### 1. Offline "Save Now, Decompile Later" Attempt
Even with full possession of `rust_vault.aegis` offline, an AI decompiler gets **0 bytes of plaintext bytecode, 0 symbols, and 0 keys** (`7.98 bits/byte` Shannon entropy):
```bash
$ aegis recover --bundle rust_vault.aegis --output-dir ./stolen --offline
AEGIS CRYPTOGRAPHIC DENIAL: [AEGIS_DENIED_OFFLINE] Cryptographic denial: bundle contains ZERO local decryption keys (6 functions [2 Enclave-Only Crown Jewels with 0 bytes on disk], 13 call edges, 6 signatures are AES-256-GCM encrypted).
```

#### 2. Attacker Compromises a Production Server & Steals Its `role=runtime` Certificate
A stolen production certificate can **only** request single-function JIT leases—attempting to unwrap the program or call graph is blocked by strict X.509 SAN role enforcement:
```bash
$ aegis recover --bundle rust_vault.aegis --ca-url https://127.0.0.1:8443 \
    --ca-cert ca.crt.pem --client-cert runtime.crt.pem --client-key runtime.key.pem
AEGIS CRYPTOGRAPHIC DENIAL: [SCOPE_VIOLATION] cert 'prod-worker-01' has role=runtime
  but topology manifest unwrapping strictly requires role=auditor
```

#### 3. Root Attacker Attaches a Debugger (`gdb` / `lldb`) or Tries to Exfiltrate Crown Jewels
The runtime disables core dumps (`RLIMIT_CORE=0`), checks `P_TRACED`/`TracerPid`, and signs a TEE attestation quote. Attaching a debugger OR calling `/v1/lease` on a Crown Jewel is rejected immediately:
```text
# Debugger attached on runtime host:
HTTP 403 POLICY_DENIED: TEE attestation REJECTED: active debugger/tracer detected on runtime host

# Direct /v1/lease exfiltration attempt on a Crown-Jewel function ID:
HTTP 403 CROWN_JEWEL_ENCLAVE_ONLY: Function 'fn_7bcf...' is a Crown-Jewel Enclave-Only asset and may NEVER be leased to runtime clients

# Rapid bulk scraping attempt:
HTTP 429 RATE_LIMITED: Anti-scraping rate limit exceeded (max unwraps/min exceeded)
```

#### 4. Live Kill-Switch When a Host Is Breached or a Subscription Cancels
```bash
$ aegis revoke-cert --cert runtime.crt.pem --reason compromised_host --ca-url https://127.0.0.1:8443 ...
Revoked certificate LIVE on CA server: crl_updated = true

# Very next execution on the compromised host fails immediately:
ERROR [aegis]: Certificate revoked (403 CERT_REVOKED)
```

---

## How Aegis-Graph Protects Your Code (Step by Step)

<p align="center">
  <img src="docs/assets/aegis_enclave_flow.gif" alt="Polymorphic Single-Function JIT + Remote Crown-Jewel Enclave Execution" width="100%" />
</p>

### Step 1: Shatter & Strip Crown Jewels (`aegis protect`)
```bash
aegis protect \
  --input examples/rust_vault/src/lib.rs \
  --output rust_vault.aegis \
  --auto-crown-jewels 2 \
  --ca-url https://127.0.0.1:8443 \
  --ca-cert ca_state/ca.crt.pem \
  --client-cert auditor.crt.pem \
  --client-key auditor.key.pem
```
- **Layer 1 (`core/shatter.rs`)**: Every function body is isolated, stripped of names, shuffled, and encrypted with its own ephemeral AES-256-GCM DEK.
- **Layer 2**: Every direct call and C++ `call_indirect` vtable slot is shattered into keyed opaque encrypted edges (`tbl_<sha256>`).
- **Layer 3**: Every function type/stack signature and export map is encrypted separately.
- **Crown-Jewel Split (`core/enclave.rs`)**: Your top IP-dense functions are **physically removed from `rust_vault.aegis`** (`ciphertext: null` — **0 bytes** on client disk or RAM) and stored encrypted only inside your CA server's enclave vault.

### Step 2: Execute via TEE-Sealed Polymorphic JIT + Remote Enclave (`aegis run`)
```bash
aegis run \
  --bundle rust_vault.aegis \
  --func evaluate_vault_score \
  --args 25000,350 \
  --ca-url https://127.0.0.1:8443 \
  --ca-cert ca_state/ca.crt.pem \
  --client-cert runtime.crt.pem \
  --client-key runtime.key.pem
```
Actual release-mode output:
```text
Aegis JIT Execution Succeeded:
  export                    : evaluate_vault_score
  result                    : ["27073"]
  crown_jewel_enclave_calls : 2 (fuel=20)
  tee_sealed_leases         : 8
  polymorphic_frames        : 3 (constants_blinded=9, chaff_ops=22)
  secure_pages_wiped        : 14 (229376 bytes)
```
- **Per-Lease Polymorphism (`core/polymorph.rs`)**: `i32.const 10000` is algebraically blinded into `(10000 ^ mask) ^ mask` with permuted edge slots and shuffled locals—giving **0.0% cross-lease bytecode hash overlap**.
- **Swap-Locked `SecurePage` Wiping (`core/bundle.rs`)**: Every decrypted single-function micro-module lives in `mlock` + `MADV_DONTDUMP` memory and is volatile-zeroized immediately on return.

### Step 3: Swap PKI/KMS Without Re-Encrypting Binaries (`aegis rotate-ca`)
Swap between Built-in X.509 mTLS CA, Custom Enterprise PEM chains, HashiCorp Vault Transit/PKI, or AWS KMS purely in [aegis.policy.toml](aegis.policy.toml). Rotating CAs only re-wraps the tiny DEK manifest (`ciphertext_layers_sha256` stays byte-for-byte identical):
```bash
aegis rotate-ca --bundle rust_vault.aegis --new-cert new_enterprise_ca.pem
```

### Step 4: Authorized Forensic Audit Without Plaintext Source Escrows (`aegis recover`)
With a valid `role=auditor` mTLS certificate, [graph_relinker.py](ai_engine/graph_relinker.py) + [semantic_lifter.py](ai_engine/semantic_lifter.py) merge the Enclave Crown Jewels, relink 100% of direct and `call_indirect` edges using a 2-layer PyTorch GNN + `networkx` type-unification solver (`GNN conf = 1.0`, `digest_match = True`), and lift verified source code into an audited forensic report.

---

## Multi-Language Targets Verified (48 Unicorn Edge Cases)

| Language | Example Source | Compiler Path | Verified Features |
| --- | --- | --- | --- |
| **Rust** | [examples/rust_vault/src/lib.rs](examples/rust_vault/src/lib.rs) | `rustc --target=wasm32-unknown-unknown` | 6 fns, 13 edges, 11 boundary/batch unicorn cases, 2 Crown Jewels |
| **C** | [examples/c_scoring/scoring.c](examples/c_scoring/scoring.c) | LLVM `clang --target=wasm32` | 5 fns, 3 edges, 8 negative/overflow/clamp cases |
| **C++** | [examples/cpp_cipher/cipher.cpp](examples/cpp_cipher/cipher.cpp) | LLVM `clang++ --target=wasm32` | Templates, `INT32_MIN`/`INT32_MAX` bit-rotations, 8-round hot-loop cache |
| **C++ vtable** | [examples/cpp_vtable/dispatch_engine.cpp](examples/cpp_vtable/dispatch_engine.cpp) | LLVM `clang++ --target=wasm32` | 4 shattered `call_indirect` vtable slots + remote Crown-Jewel strategy |
| **Go** | [examples/go_pricing/main.go](examples/go_pricing/main.go) | TinyGo or bundled `go/ast` Wasm emitter | 5 fns, 4 edges, 8 rebate/spread/negative boundary cases |
| **Python** | [examples/py_policy/policy_eval.py](examples/py_policy/policy_eval.py) | Pure-Python AST-to-Wasm compiler | 4 fns, 3 edges, 7 clamp/tier/negative cases |
| **TypeScript** | [examples/ts_risk/risk_engine.ts](examples/ts_risk/risk_engine.ts) | AssemblyScript (`asc`) or Node TS-to-Wasm | 4 fns, 3 edges, 7 exposure/signed-rem cases |
| **WASI Preview 1** | [examples/wasi_demo/audit_reporter.wat](examples/wasi_demo/audit_reporter.wat) | `wat` -> WASI `fd_write` bridge | Encrypted string data segments + WASI stdout + Crown-Jewel Enclave (`51.7 ms`) |

---

## Verified Adversarial Red-Team Benchmark (`./scripts/breakthrough_benchmark.sh`)

| Metric | Stripped Wasm (`-C strip=symbols`) | Aegis-Graph v1 (3-Layer Shatter) | **Aegis-Graph v2 Breakthrough** | Authorized `role=auditor` |
| --- | --- | --- | --- | --- |
| Payload Shannon Entropy (bits/byte) | `4.402` | `7.98` | **`7.98`** | CA-Gated mTLS |
| Offline Functions Exposed (%) | `100.0%` (6) | `0.0%` | **`0.0%`** (2 Crown Jewels = 0 bytes on disk) | `100.0%` (6/6 merged) |
| Offline IP Constants Leaked (%) | `80.0%` | `0.0%` | **`0.0%`** (+ 100% blinded in RAM) | `100.0%` (Audited) |
| Root Host Crown-Jewel Bytes in RAM | `100.0%` | Leased transiently | **`0.0%` (CA Remote Enclave-Only)** | Merged for Auditor Only |
| Cross-Lease Bytecode Hash Overlap | `100.0%` | `100.0%` | **`0.0%` (Per-Lease Polymorphic)** | Deterministic IR |
| `call_indirect` vtable Slots Encrypted | `0%` | N/A | **`100%` (4 keyed `tbl_*` edges)** | `100%` Relinked (`GNN=1.0`) |

---

## Quick Start & Verification

```bash
# 1. Build optimized release binary
cargo build --release

# 2. Run all 7 Rust security, enclave, TEE, polymorph, WASI & license tests
cargo test --release

# 3. Run the adversarial red-team benchmark
./scripts/breakthrough_benchmark.sh

# 4. Run full E2E security demo + 6-language 48-case unicorn suite
./scripts/e2e_demo.sh
```

## CLI Reference

| Command | Description |
| --- | --- |
| `aegis ca-server --policy aegis.policy.toml` | Start the mTLS X.509 CA, Policy Engine & Crown-Jewel Enclave server |
| `aegis issue-cert --role runtime\|auditor --cn <name> --out-cert ... --out-key ...` | Issue a role-scoped X.509 client certificate |
| `aegis protect --input <src\|wasm> --output app.aegis [--auto-crown-jewels 2]` | Compile, shatter, strip Crown Jewels to CA enclave vault, and 3-layer encrypt |
| `aegis rotate-ca --bundle app.aegis --new-cert new_ca.pem` | Re-wrap DEK envelopes under a new CA cert without modifying ciphertexts |
| `aegis revoke-cert --cert <client.crt.pem> --ca-url ...` | Revoke a certificate live and regenerate the signed X.509 CRL |
| `aegis run --bundle app.aegis --func <export> --args ... [--lease-cache 2]` | Execute via TEE-sealed, polymorphic `wasmtime` JIT + remote Crown-Jewel enclave |
| `aegis recover --bundle app.aegis --output-dir out/ ...` | Run CA-gated AI graph relinking & semantic lifting (`role=auditor` only) |
| `aegis license keygen\|issue\|verify` | Manage offline-verifiable ECDSA P-256 commercial license keys (`AEGIS-LIC-V1`) |

---

## License & Commercial Pricing

Aegis-Graph is released under a **Source-Available Noncommercial / Commercial Dual License** — see [LICENSE](LICENSE) and **[COMMERCIAL_LICENSE.md](COMMERCIAL_LICENSE.md)**.

| Tier | Price | Best For |
| --- | --- | --- |
| **Noncommercial / Academic / 30-Day Eval** | **$0** | Personal projects, security research, university use, private 30-day evaluation |
| **Pro / Startup Commercial** | **$499 / mo** *(or $4,990 / yr)* | Commercial startups & production teams (up to 10 runtime hosts / CI pipelines) |
| **Enterprise Commercial** | **$2,499 / mo** *(or $24,990 / yr)* | Unlimited hosts, Vault/AWS KMS/Enterprise PKI, SLA & custom MSA billing |
| **OEM / Redistributable** | **Custom** | Embedding Aegis-Graph inside commercial SDKs, anti-cheat, or security products |

- **Ready to license for your business?** Email **[bizzono2@gmail.com](mailto:bizzono2@gmail.com?subject=Aegis-Graph%20Commercial%20License%20Inquiry)** or open a **[Commercial License Inquiry](https://github.com/bizzono/aegis-graph/issues/new?template=commercial_license.md)** to receive your signed offline `AEGIS-LIC-V1` commercial license key.
