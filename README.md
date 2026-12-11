# Aegis-Graph

[![CI & Security Verification](https://github.com/bizzono/aegis-graph/actions/workflows/ci.yml/badge.svg)](https://github.com/bizzono/aegis-graph/actions/workflows/ci.yml)
[![License: Noncommercial / Commercial](https://img.shields.io/badge/License-Noncommercial%20%2F%20Paid%20Commercial-blue.svg)](COMMERCIAL_LICENSE.md)

**Universal, language-agnostic WebAssembly code protection and CA-gated AI forensic reconstruction** engineered to defeat *"save now, decompile later"* and modern LLM/AI reverse-engineering attacks.

## Breakthrough Security Architecture

1. **Zero Local Secrets ("Save Now, Decompile Later" Defense — `core/bundle.rs`)**
   - Every function body (Layer 1), direct & `call_indirect` call-graph edge (Layer 2), function type/stack signature (Layer 3), and module manifest/data segment (Layer 0) is encrypted with its own unique ephemeral **AES-256-GCM** DEK.
   - DEKs are envelope-wrapped under the configured CA/KMS public key (**ECIES P-256 + HKDF-SHA256 + AES-256-GCM**, **RSA-OAEP-SHA256**, HashiCorp Vault Transit, or AWS KMS) and zeroized immediately from memory.
   - Resulting `.aegis` bundles have **~7.98 bits/byte Shannon entropy** and contain **zero decryption keys, zero plaintext opcodes, zero plaintext export symbols, and zero plaintext IP constants**.

2. **Crown-Jewel Split Remote Enclave Execution (`core/enclave.rs`, `--crown-jewels` / `--auto-crown-jewels`)**
   - High-IP functions (explicitly named or auto-selected by bitwise/arithmetic/centrality heuristic) are **physically stripped from the client `.aegis` bundle** (0 bytes on client disk or RAM) and confined to an encrypted CA-side enclave vault (`<state_dir>/enclave_vault/`).
   - At runtime, traversing an encrypted Layer-2 edge targeting a Crown Jewel transparently executes it inside a **fuel-metered server-side `wasmtime` enclave sandbox** (`POST /v1/enclave/exec`), returning only scalar return values.
   - Any attempt by a compromised runtime host to lease a Crown Jewel via `/v1/lease` is blocked with **`403 CROWN_JEWEL_ENCLAVE_ONLY`** and logged as a tamper-evident security alert.

3. **TEE Attestation, Ephemeral P-256 Lease Sealing & Anti-Debug Hardening (`core/tee_attestation.rs`)**
   - Every runtime session disables OS core dumps (`RLIMIT_CORE=0`, Linux `PR_SET_DUMPABLE=0`), probes for active debuggers/tracers (`P_TRACED` / `TracerPid`), hashes PCR0/PCR1/PCR2 measurements, and generates a fresh ephemeral P-256 sealing keypair inside a signed attestation quote.
   - The CA verifies the quote signature, measurement PCRs, and anti-debugger policy (`deny_debugger = true`) and **seals every leased DEK directly to the client's ephemeral P-256 public key** (zero plaintext DEKs on the HTTP layer).

4. **Per-Lease Polymorphic Bytecode Mutation (`core/polymorph.rs`)**
   - Every `role=runtime` function lease carries a fresh 256-bit cryptographic seed driving semantics-preserving Wasm mutation:
     - **Algebraic constant blinding** (`i32.const C` -> `(C ^ m) ^ m`, `(C - k) + k`, `(C + k) - k`),
     - **Edge import slot permutation** (`call 0` in Lease 1 != `call 0` in Lease 2),
     - **Stack-neutral algebraic & opaque-zero dead-branch chaff injection**, and
     - **Non-parameter local slot shuffling + decoy locals**.
   - Achieves **0.0% cross-lease bytecode hash overlap** while preserving bit-for-bit execution equivalence across all languages.

5. **Production Wasm Coverage (`core/shatter.rs` & `core/runtime.rs`)**
   - **`call_indirect` vtable Shattering**: Virtual dispatch tables and function-pointer elements are shattered into keyed opaque Layer-2 edges (`tbl_<sha256>`) with dynamic spec-compliant signature checking—and can dispatch directly into remote Crown-Jewel Enclave functions.
   - **WASI Preview 1 Host Bridge**: Supports external `wasi_snapshot_preview1` imports (`fd_write`, `clock_time_get`, `random_get`, `args_*`, `environ_*`, `proc_exit`) over encrypted data segments & shared sandboxed linear memory.
   - **Swap-Locked `SecurePage` Wiping & Bounded Hot-Loop Lease Cache**: Compiles single-function micro-modules in `mlock`/`MADV_DONTDUMP` pages wiped on return, with optional `--lease-cache <N>` bounded short-TTL caching for hot loops.

6. **Swappable PKI / CA Providers & Declarative Policy (`core/ca_provider.rs`, `core/policy.rs`, `aegis.policy.toml`)**
   - Swap between `builtin` (`rcgen` + `rustls` + `axum` + live RFC 5280 CRL/OCSP), `custom_pem`, `vault` (HashiCorp Vault Transit/PKI), and `aws_kms` (SigV4) via `aegis.policy.toml`.
   - `aegis rotate-ca --bundle app.aegis --new-cert new_ca.pem` re-wraps only the DEK manifest without altering a single function ciphertext byte.

7. **CA-Gated AI Graph Relinker & Semantic Lifter (`ai_engine/`)**
   - Strictly gated to `role=auditor` mTLS sessions (`role=runtime` rejected with `403 SCOPE_VIOLATION`; offline attempts fail with `AEGIS_DENIED_OFFLINE`).
   - Merges CA-side Enclave Crown Jewels, relinks 100% of direct + `call_indirect` edges using a 2-layer PyTorch message-passing GNN (`AegisEdgeRelinkerGNN`) + `networkx` type/stack-unification solver, and lifts structured source code via symbolic SSA lifting + OpenAI/Ollama-compatible LLM refinement.

## Verified Adversarial Red-Team Benchmark (`./scripts/breakthrough_benchmark.sh`)

| Metric | Stripped Wasm (`-C strip=symbols`) | Aegis-Graph v1 (3-Layer Shatter) | **Aegis-Graph v2 Breakthrough** | Authorized `role=auditor` |
| --- | --- | --- | --- | --- |
| Payload Shannon Entropy (bits/byte) | `4.402` | `7.98` | **`7.98`** | CA-Gated mTLS |
| Offline Functions Exposed (%) | `100.0%` (6) | `0.0%` | **`0.0%`** (2 Crown Jewels = 0 bytes on disk) | `100.0%` (6/6 merged) |
| Offline IP Constants Leaked (%) | `80.0%` | `0.0%` | **`0.0%`** (+ 100% blinded in RAM) | `100.0%` (Audited) |
| Root Host Crown-Jewel Bytes in RAM | `100.0%` | Leased transiently | **`0.0%` (CA Remote Enclave-Only)** | Merged for Auditor Only |
| Cross-Lease Bytecode Hash Overlap | `100.0%` | `100.0%` | **`0.0%` (Per-Lease Polymorphic)** | Deterministic IR |
| `call_indirect` vtable Slots Encrypted | `0%` | N/A | **`100%` (4 keyed `tbl_*` edges)** | `100%` Relinked (`GNN=1.0`) |

## Quick Start & Verification

```bash
# 1. Build optimized release binary
cargo build --release

# 2. Run all 6 Rust security & breakthrough integration tests
cargo test --release

# 3. Run the adversarial red-team benchmark (Crown-Jewel Enclave, TEE, Polymorph, vtable, WASI)
./scripts/breakthrough_benchmark.sh

# 4. Run full end-to-end security demo + 6-language 48-case unicorn suite (Rust, C, C++, Go, Python, TS)
./scripts/e2e_demo.sh
```

## CLI Reference

| Command | Description |
| --- | --- |
| `aegis ca-server --policy aegis.policy.toml` | Start the mTLS X.509 CA, Policy Engine & Crown-Jewel Enclave server |
| `aegis issue-cert --role runtime\|auditor --cn <name> --out-cert ... --out-key ...` | Issue a role-scoped X.509 client certificate |
| `aegis protect --input <src\|wasm> --output app.aegis [--auto-crown-jewels 2] [--crown-jewels fn1]` | Compile, shatter, strip Crown Jewels to CA enclave vault, and 3-layer encrypt |
| `aegis rotate-ca --bundle app.aegis --new-cert new_ca.pem` | Re-wrap DEK envelopes under a new CA cert without modifying ciphertexts |
| `aegis revoke-cert --cert <client.crt.pem> --ca-url ...` | Revoke a certificate live and regenerate the signed X.509 CRL |
| `aegis run --bundle app.aegis --func <export> --args ... [--lease-cache 2]` | Execute via TEE-sealed, polymorphic `wasmtime` JIT + remote Crown-Jewel enclave |
| `aegis recover --bundle app.aegis --output-dir out/ ...` | Run CA-gated AI graph relinking & semantic lifting (`role=auditor` only) |
| `aegis license keygen\|issue\|verify` | Manage offline-verifiable ECDSA P-256 commercial license keys (`AEGIS-LIC-V1`) |

## License & Commercial Pricing

Aegis-Graph is released under a **Source-Available Noncommercial / Commercial Dual License** — see [LICENSE](LICENSE) and **[COMMERCIAL_LICENSE.md](COMMERCIAL_LICENSE.md)**.

| Tier | Price | Best For |
| --- | --- | --- |
| **Noncommercial / Academic / 30-Day Eval** | **$0** | Personal projects, security research, university use, private 30-day evaluation |
| **Pro / Startup Commercial** | **$499 / mo** *(or $4,990 / yr)* | Commercial startups & production teams (up to 10 runtime hosts / CI pipelines) |
| **Enterprise Commercial** | **$2,499 / mo** *(or $24,990 / yr)* | Unlimited hosts, Vault/AWS KMS/Enterprise PKI, SLA & custom MSA billing |
| **OEM / Redistributable** | **Custom** | Embedding Aegis-Graph inside commercial SDKs, anti-cheat, or security products |

- **Ready to license for your business?** Email **[bizzono2@gmail.com](mailto:bizzono2@gmail.com?subject=Aegis-Graph%20Commercial%20License%20Inquiry)** or open a **[Commercial License Inquiry](https://github.com/bizzono/aegis-graph/issues/new?template=commercial_license.md)** to receive your signed offline `AEGIS-LIC-V1` commercial license key.
