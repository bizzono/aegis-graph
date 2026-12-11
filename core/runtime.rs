use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::{DateTime, Utc};
use rand::rngs::OsRng;
use rand::RngCore;
use tracing::info;
use wasm_encoder::{
    EntityType, ExportKind, ExportSection, FunctionSection, GlobalType as EncGlobalType,
    ImportSection, MemoryType as EncMemoryType, Module as EncModule, RawSection, SectionId,
    TypeSection,
};
use wasmtime::{
    AsContextMut, Caller, Engine as WasmEngine, Extern, FuncType, Global, GlobalType, Linker,
    Memory, MemoryType, Module as WasmModule, Mutability, Store, Val, ValType as WtValType,
};
use zeroize::{Zeroize, Zeroizing};

use crate::bundle::{
    aes_gcm_decrypt, secure_memory_wipe_stats, AegisBundle, CallEdgePayload, ExecutionLocality,
    ExternalImportSpec, FunctionBodyPayload, FunctionSignaturePayload, ModuleManifestPayload,
    SecurePage, WasmValType,
};
use crate::ca_server::{EnclaveExecRequest, LeaseRequest, LeaseResponse};
use crate::enclave::{EnclaveExecResult, WireWasmVal};
use crate::policy::{compute_local_host_fingerprint, EnvironmentAttestation};
use crate::polymorph::polymorph_function_body;
use crate::tee_attestation::EphemeralTeeSession;
use crate::{AegisError, AegisResult};

/// Connection & mTLS identity settings for the JIT runtime.
#[derive(Debug, Clone)]
pub struct RuntimeMtlsConfig {
    pub ca_url: String,
    pub ca_cert_pem: String,
    pub client_cert_pem: String,
    pub client_key_pem: String,
}

/// Optional execution tuning flags for `aegis run`.
#[derive(Debug, Clone)]
pub struct RuntimeExecOptions {
    /// Bounded hot-loop frame cache capacity (`0` = strict zero-cache per-call wipe; e.g. `2` = cache at most 2 hot frames until lease TTL / return).
    pub max_cached_frames: usize,
    /// Apply CA-seeded per-lease polymorphic bytecode mutation when enabled by CA policy.
    pub enable_polymorphism: bool,
    /// Attach signed TEE attestation quote & enforce ephemeral P-256 lease sealing.
    pub enable_tee_sealing: bool,
    /// Test-only thread-safe flag to simulate an attached debugger without mutating process env vars.
    pub simulate_debugger: bool,
}

impl Default for RuntimeExecOptions {
    fn default() -> Self {
        Self {
            max_cached_frames: 0,
            enable_polymorphism: true,
            enable_tee_sealing: true,
            simulate_debugger: false,
        }
    }
}

/// Rich security & execution telemetry returned by `aegis run`.
#[derive(Debug, Clone)]
pub struct ExecutionResult {
    pub export_name: String,
    pub return_values: Vec<String>,
    pub functions_leased: usize,
    pub edges_leased: usize,
    pub indirect_table_dispatches: usize,
    pub crown_jewel_enclave_calls: usize,
    pub enclave_fuel_consumed: u64,
    pub tee_sealed_leases: usize,
    pub polymorphic_frames: usize,
    pub constants_blinded: usize,
    pub chaff_ops_injected: usize,
    pub unique_polymorphic_hashes: Vec<String>,
    pub lease_cache_hits: usize,
    pub lease_ids: Vec<String>,
    pub wasi_stdout: String,
    pub exec_duration_ms: f64,
    pub secure_pages_wiped: u64,
    pub secure_bytes_wiped: u64,
}

/// mTLS HTTP client speaking to `/v1/lease` and `/v1/enclave/exec`.
pub struct CaLeaseClient {
    ca_url: String,
    http: reqwest::Client,
}

impl CaLeaseClient {
    pub fn new(cfg: &RuntimeMtlsConfig) -> AegisResult<Self> {
        crate::bundle::install_rustls_crypto_provider();

        let ca_cert = reqwest::Certificate::from_pem(cfg.ca_cert_pem.as_bytes())
            .map_err(|e| AegisError::Runtime(format!("Invalid CA cert PEM: {}", e)))?;

        let combined_identity = Zeroizing::new(format!(
            "{}\n{}",
            cfg.client_cert_pem.trim(),
            cfg.client_key_pem.trim()
        ));
        let identity = reqwest::Identity::from_pem(combined_identity.as_bytes())
            .map_err(|e| AegisError::Runtime(format!("Invalid mTLS client identity PEM: {}", e)))?;

        let http = reqwest::Client::builder()
            .use_rustls_tls()
            .tls_built_in_root_certs(false)
            .add_root_certificate(ca_cert)
            .identity(identity)
            .timeout(std::time::Duration::from_secs(20))
            .build()
            .map_err(|e| AegisError::Runtime(format!("Failed to build mTLS HTTP client: {}", e)))?;

        Ok(Self {
            ca_url: cfg.ca_url.trim_end_matches('/').to_string(),
            http,
        })
    }

    fn map_http_error(status: reqwest::StatusCode, text: String, context: &str) -> AegisError {
        if status.as_u16() == 429 {
            return AegisError::RateLimited(format!("CA rejected {} ({}): {}", context, status, text));
        }
        if text.contains("CERT_REVOKED") {
            return AegisError::CertRevoked(format!("CA rejected {} ({}): {}", context, status, text));
        }
        if text.contains("CROWN_JEWEL_ENCLAVE_ONLY") {
            return AegisError::CrownJewelViolation(format!(
                "CA rejected {} ({}): {}",
                context, status, text
            ));
        }
        if text.contains("SCOPE_VIOLATION") {
            return AegisError::ScopeViolation(format!(
                "CA rejected {} ({}): {}",
                context, status, text
            ));
        }
        AegisError::PolicyDenied(format!("CA denied {} ({}): {}", context, status, text))
    }

    pub async fn request_lease(&self, req: &LeaseRequest) -> AegisResult<LeaseResponse> {
        let url = format!("{}/v1/lease", self.ca_url);
        let resp = self
            .http
            .post(&url)
            .json(req)
            .send()
            .await
            .map_err(|e| AegisError::Runtime(format!("mTLS CA connection failed: {}", e)))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_error(status, text, "lease"));
        }

        let lease: LeaseResponse = resp
            .json()
            .await
            .map_err(|e| AegisError::Runtime(format!("Invalid lease JSON from CA: {}", e)))?;

        let exp = DateTime::parse_from_rfc3339(&lease.expires_at)
            .map_err(|e| AegisError::Runtime(format!("Invalid lease expires_at: {}", e)))?
            .with_timezone(&Utc);
        if Utc::now() > exp {
            return Err(AegisError::PolicyDenied(
                "Received already-expired execution lease from CA".into(),
            ));
        }
        Ok(lease)
    }

    pub async fn execute_crown_jewel(
        &self,
        req: &EnclaveExecRequest,
    ) -> AegisResult<EnclaveExecResult> {
        let url = format!("{}/v1/enclave/exec", self.ca_url);
        let resp = self
            .http
            .post(&url)
            .json(req)
            .send()
            .await
            .map_err(|e| AegisError::Enclave(format!("mTLS enclave exec failed: {}", e)))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_error(status, text, "enclave/exec"));
        }

        resp.json()
            .await
            .map_err(|e| AegisError::Enclave(format!("Invalid enclave JSON from CA: {}", e)))
    }
}

#[derive(Default)]
struct ExecutionTelemetry {
    functions_leased: usize,
    edges_leased: usize,
    indirect_table_dispatches: usize,
    crown_jewel_enclave_calls: usize,
    enclave_fuel_consumed: u64,
    tee_sealed_leases: usize,
    polymorphic_frames: usize,
    constants_blinded: usize,
    chaff_ops_injected: usize,
    unique_polymorphic_hashes: Vec<String>,
    lease_cache_hits: usize,
    lease_ids: Vec<String>,
}

struct CachedMicroFrame {
    wasm_module: WasmModule,
    sig: FunctionSignaturePayload,
    body_indirect_sites: Vec<crate::bundle::IndirectCallSiteSpec>,
    resolved_edges: Vec<CallEdgePayload>,
    expires_at: DateTime<Utc>,
}

struct BoundedFrameCache {
    capacity: usize,
    order: VecDeque<String>,
    entries: HashMap<String, CachedMicroFrame>,
}

impl BoundedFrameCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            order: VecDeque::new(),
            entries: HashMap::new(),
        }
    }

    fn get_valid(&mut self, fn_id: &str) -> Option<(WasmModule, FunctionSignaturePayload, Vec<crate::bundle::IndirectCallSiteSpec>, Vec<CallEdgePayload>)> {
        if self.capacity == 0 {
            return None;
        }
        let now = Utc::now();
        if let Some(entry) = self.entries.get(fn_id) {
            if now <= entry.expires_at {
                return Some((
                    entry.wasm_module.clone(),
                    entry.sig.clone(),
                    entry.body_indirect_sites.clone(),
                    entry.resolved_edges.clone(),
                ));
            }
        }
        self.entries.remove(fn_id);
        self.order.retain(|k| k != fn_id);
        None
    }

    fn insert(&mut self, fn_id: String, frame: CachedMicroFrame) {
        if self.capacity == 0 {
            return;
        }
        if !self.entries.contains_key(&fn_id) {
            while self.order.len() >= self.capacity {
                if let Some(evicted) = self.order.pop_front() {
                    self.entries.remove(&evicted);
                }
            }
            self.order.push_back(fn_id.clone());
        }
        self.entries.insert(fn_id, frame);
    }

    fn wipe_all(&mut self) {
        self.entries.clear();
        self.order.clear();
    }
}

struct SharedJitContext {
    bundle: AegisBundle,
    bundle_sha256: String,
    ca_client: CaLeaseClient,
    tee_session: EphemeralTeeSession,
    exec_opts: RuntimeExecOptions,
    tokio_handle: tokio::runtime::Handle,
    engine: WasmEngine,
    telemetry: Mutex<ExecutionTelemetry>,
    frame_cache: Mutex<BoundedFrameCache>,
    shared_memory_spec: Option<crate::bundle::MemorySpec>,
    shared_globals_spec: Vec<crate::bundle::GlobalSpec>,
    external_imports: Vec<ExternalImportSpec>,
}

struct StoreEnvState {
    shared_memory: Option<Memory>,
    shared_globals: Vec<Global>,
    wasi_stdout: Vec<u8>,
}

impl SharedJitContext {
    fn build_attestation_and_quote(
        &self,
    ) -> AegisResult<(
        EnvironmentAttestation,
        Option<crate::tee_attestation::TeeAttestationQuote>,
    )> {
        let (host_fingerprint, hostname, os_arch) = compute_local_host_fingerprint();
        let att = EnvironmentAttestation {
            bundle_id: self.bundle.bundle_id.clone(),
            bundle_sha256: self.bundle_sha256.clone(),
            original_wasm_sha256: self.bundle.original_wasm_sha256.clone(),
            host_fingerprint: host_fingerprint.clone(),
            hostname,
            os_arch,
            timestamp_unix: Utc::now().timestamp(),
        };
        let quote = if self.exec_opts.enable_tee_sealing {
            Some(
                self.tee_session
                    .generate_quote(&self.bundle_sha256, &host_fingerprint)?,
            )
        } else {
            None
        };
        Ok((att, quote))
    }

    fn unwrap_lease_dek(
        &self,
        lease: &LeaseResponse,
        aad: &[u8],
    ) -> AegisResult<Zeroizing<[u8; 32]>> {
        if lease.tee_sealed {
            let sealed = lease.sealed_dek.as_ref().ok_or_else(|| {
                AegisError::Crypto("TEE-sealed lease missing sealed_dek payload".into())
            })?;
            self.telemetry.lock().unwrap().tee_sealed_leases += 1;
            self.tee_session.unseal_dek(sealed, aad)
        } else {
            let b64 = lease
                .dek_b64
                .as_deref()
                .ok_or_else(|| AegisError::Crypto("Lease missing dek_b64".into()))?;
            Self::decode_dek_b64(b64)
        }
    }

    fn unwrap_lease_sig_dek(
        &self,
        lease: &LeaseResponse,
        sig_aad: &[u8],
    ) -> AegisResult<Zeroizing<[u8; 32]>> {
        if lease.tee_sealed {
            let sealed = lease.sealed_signature_dek.as_ref().ok_or_else(|| {
                AegisError::Crypto("TEE-sealed function lease missing sealed_signature_dek".into())
            })?;
            self.tee_session.unseal_dek(sealed, sig_aad)
        } else {
            let b64 = lease
                .signature_dek_b64
                .as_deref()
                .ok_or_else(|| AegisError::Crypto("Function lease missing signature_dek_b64".into()))?;
            Self::decode_dek_b64(b64)
        }
    }

    fn decode_dek_b64(b64: &str) -> AegisResult<Zeroizing<[u8; 32]>> {
        let bytes = Zeroizing::new(
            B64.decode(b64)
                .map_err(|e| AegisError::Crypto(format!("Invalid DEK b64: {}", e)))?,
        );
        if bytes.len() != 32 {
            return Err(AegisError::Crypto("Lease DEK must be 32 bytes".into()));
        }
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(&bytes);
        Ok(arr)
    }

    fn lease_and_decrypt_manifest(&self) -> AegisResult<ModuleManifestPayload> {
        let m = &self.bundle.encrypted_manifest;
        let aad = self.bundle.aad_for("manifest", &m.manifest_id);
        let (attestation, tee_quote) = self.build_attestation_and_quote()?;
        let req = LeaseRequest {
            attestation,
            tee_quote,
            lease_kind: "manifest".to_string(),
            target_id: m.manifest_id.clone(),
            wrapped_dek: m.wrapped_dek.clone(),
            aad_b64: B64.encode(&aad),
            signature_id: None,
            signature_wrapped_dek: None,
            signature_aad_b64: None,
        };
        let lease = self
            .tokio_handle
            .block_on(self.ca_client.request_lease(&req))?;
        self.telemetry
            .lock()
            .unwrap()
            .lease_ids
            .push(lease.lease_id.clone());

        let dek = self.unwrap_lease_dek(&lease, &aad)?;
        let pt = aes_gcm_decrypt(&dek, &m.ciphertext, &aad)?;
        drop(dek);

        let secure_page = SecurePage::from_slice(&pt)?;
        drop(pt);
        let manifest: ModuleManifestPayload = serde_json::from_slice(&secure_page)?;
        drop(secure_page);
        Ok(manifest)
    }

    fn is_enclave_only(&self, opaque_fn_id: &str) -> bool {
        self.bundle
            .encrypted_functions
            .iter()
            .find(|f| f.opaque_fn_id == opaque_fn_id)
            .map(|f| f.execution_locality == ExecutionLocality::EnclaveOnly)
            .unwrap_or(false)
    }

    fn execute_crown_jewel_remote(
        &self,
        opaque_fn_id: &str,
        args: &[Val],
    ) -> AegisResult<Vec<Val>> {
        let (attestation, tee_quote) = self.build_attestation_and_quote()?;
        let wire_args = args
            .iter()
            .map(WireWasmVal::from_wt)
            .collect::<AegisResult<Vec<_>>>()?;

        let req = EnclaveExecRequest {
            attestation,
            tee_quote,
            bundle_id: self.bundle.bundle_id.clone(),
            opaque_fn_id: opaque_fn_id.to_string(),
            args: wire_args,
        };

        let res = self
            .tokio_handle
            .block_on(self.ca_client.execute_crown_jewel(&req))?;
        {
            let mut t = self.telemetry.lock().unwrap();
            t.crown_jewel_enclave_calls += 1;
            t.enclave_fuel_consumed += res.fuel_consumed;
        }
        info!(
            "[ENCLAVE-RPC] Crown Jewel {} executed remotely on CA (fuel={}, receipt={}..., 0 bytes on client)",
            opaque_fn_id,
            res.fuel_consumed,
            &res.enclave_receipt_sha256[..12]
        );
        Ok(res.results.iter().map(WireWasmVal::to_wt).collect())
    }

    fn lease_and_decrypt_function(
        &self,
        opaque_fn_id: &str,
    ) -> AegisResult<(
        FunctionBodyPayload,
        FunctionSignaturePayload,
        String,
        DateTime<Utc>,
        Option<[u8; 32]>,
    )> {
        let fn_entry = self
            .bundle
            .encrypted_functions
            .iter()
            .find(|f| f.opaque_fn_id == opaque_fn_id)
            .ok_or_else(|| {
                AegisError::Runtime(format!("Unknown opaque function ID '{}'", opaque_fn_id))
            })?;

        if fn_entry.execution_locality == ExecutionLocality::EnclaveOnly {
            return Err(AegisError::CrownJewelViolation(format!(
                "Function '{}' is EnclaveOnly and cannot be leased locally",
                opaque_fn_id
            )));
        }

        let fn_ct = fn_entry
            .ciphertext
            .as_ref()
            .ok_or_else(|| AegisError::Runtime("Missing client ciphertext".into()))?;
        let fn_wdek = fn_entry
            .wrapped_dek
            .as_ref()
            .ok_or_else(|| AegisError::Runtime("Missing client wrapped_dek".into()))?;

        let sig_entry = self
            .bundle
            .encrypted_signatures
            .iter()
            .find(|s| s.sig_id == fn_entry.sig_id)
            .ok_or_else(|| {
                AegisError::Runtime(format!("Missing encrypted signature '{}'", fn_entry.sig_id))
            })?;

        let fn_aad = self.bundle.aad_for("fn", &fn_entry.opaque_fn_id);
        let sig_aad = self.bundle.aad_for("sig", &sig_entry.sig_id);
        let (attestation, tee_quote) = self.build_attestation_and_quote()?;

        let req = LeaseRequest {
            attestation,
            tee_quote,
            lease_kind: "function".to_string(),
            target_id: fn_entry.opaque_fn_id.clone(),
            wrapped_dek: fn_wdek.clone(),
            aad_b64: B64.encode(&fn_aad),
            signature_id: Some(sig_entry.sig_id.clone()),
            signature_wrapped_dek: Some(sig_entry.wrapped_dek.clone()),
            signature_aad_b64: Some(B64.encode(&sig_aad)),
        };

        let lease = self
            .tokio_handle
            .block_on(self.ca_client.request_lease(&req))?;
        let expires_at = DateTime::parse_from_rfc3339(&lease.expires_at)
            .map_err(|e| AegisError::Runtime(format!("Invalid expires_at: {}", e)))?
            .with_timezone(&Utc);
        {
            let mut t = self.telemetry.lock().unwrap();
            t.functions_leased += 1;
            t.lease_ids.push(lease.lease_id.clone());
        }

        let fn_dek = self.unwrap_lease_dek(&lease, &fn_aad)?;
        let sig_dek = self.unwrap_lease_sig_dek(&lease, &sig_aad)?;

        let sig_pt = aes_gcm_decrypt(&sig_dek, &sig_entry.ciphertext, &sig_aad)?;
        drop(sig_dek);
        let sig_page = SecurePage::from_slice(&sig_pt)?;
        drop(sig_pt);
        let sig_payload: FunctionSignaturePayload = serde_json::from_slice(&sig_page)?;
        drop(sig_page);

        let fn_pt = aes_gcm_decrypt(&fn_dek, fn_ct, &fn_aad)?;
        drop(fn_dek);
        let fn_page = SecurePage::from_slice(&fn_pt)?;
        drop(fn_pt);
        let body_payload: FunctionBodyPayload = serde_json::from_slice(&fn_page)?;
        drop(fn_page);

        let polymorph_seed = if self.exec_opts.enable_polymorphism {
            lease.polymorph_seed_b64.as_deref().and_then(|b64| {
                B64.decode(b64)
                    .ok()
                    .and_then(|v| <[u8; 32]>::try_from(v).ok())
            })
        } else {
            None
        };

        Ok((body_payload, sig_payload, lease.lease_id, expires_at, polymorph_seed))
    }

    fn lease_and_decrypt_edge(&self, edge_id: &str) -> AegisResult<CallEdgePayload> {
        let edge_entry = self
            .bundle
            .encrypted_edges
            .iter()
            .find(|e| e.edge_id == edge_id)
            .ok_or_else(|| AegisError::Runtime(format!("Unknown encrypted edge '{}'", edge_id)))?;
        let edge_aad = self.bundle.aad_for("edge", &edge_entry.edge_id);
        let (attestation, tee_quote) = self.build_attestation_and_quote()?;

        let req = LeaseRequest {
            attestation,
            tee_quote,
            lease_kind: "edge".to_string(),
            target_id: edge_entry.edge_id.clone(),
            wrapped_dek: edge_entry.wrapped_dek.clone(),
            aad_b64: B64.encode(&edge_aad),
            signature_id: None,
            signature_wrapped_dek: None,
            signature_aad_b64: None,
        };
        let lease = self
            .tokio_handle
            .block_on(self.ca_client.request_lease(&req))?;
        {
            let mut t = self.telemetry.lock().unwrap();
            t.edges_leased += 1;
            t.lease_ids.push(lease.lease_id.clone());
        }

        let edge_dek = self.unwrap_lease_dek(&lease, &edge_aad)?;
        let edge_pt = aes_gcm_decrypt(&edge_dek, &edge_entry.ciphertext, &edge_aad)?;
        drop(edge_dek);
        let edge_page = SecurePage::from_slice(&edge_pt)?;
        drop(edge_pt);
        let payload: CallEdgePayload = serde_json::from_slice(&edge_page)?;
        drop(edge_page);
        Ok(payload)
    }

    /// Assembles a minimal single-function Wasm micro-module inside a swap-locked `SecurePage`.
    /// Import ordering matches Pass 2 of `shatter.rs` and `polymorph.rs`:
    ///   `[0 .. external_imports.len())`          -> external host/WASI imports
    ///   `[+0 .. +edges.len())`                   -> `aegis_edge::e{i}`
    ///   `[+0 .. +indirect_call_sites.len())`     -> `aegis_indirect::t{i}`
    ///   `self_func_idx = total_imported_funcs`   -> `__aegis_entry`
    fn assemble_single_function_micro_module(
        &self,
        body_wasm_b64: &str,
        sig: &FunctionSignaturePayload,
        edges: &[CallEdgePayload],
        indirect_sites: &[crate::bundle::IndirectCallSiteSpec],
    ) -> AegisResult<SecurePage> {
        let mut module = EncModule::new();
        let ext_count = self.external_imports.len();
        let edge_count = edges.len();
        let ind_count = indirect_sites.len();

        // 1. Types section
        let mut types = TypeSection::new();
        for ext in &self.external_imports {
            let p: Vec<wasm_encoder::ValType> = ext.params.iter().map(|v| v.to_encoder()).collect();
            let r: Vec<wasm_encoder::ValType> =
                ext.results.iter().map(|v| v.to_encoder()).collect();
            types.ty().function(p, r);
        }
        for edge in edges {
            let p: Vec<wasm_encoder::ValType> =
                edge.target_params.iter().map(|v| v.to_encoder()).collect();
            let r: Vec<wasm_encoder::ValType> =
                edge.target_results.iter().map(|v| v.to_encoder()).collect();
            types.ty().function(p, r);
        }
        for site in indirect_sites {
            // `call_indirect` takes (expected_params..., i32_table_slot_idx) -> expected_results
            let mut p: Vec<wasm_encoder::ValType> =
                site.expected_params.iter().map(|v| v.to_encoder()).collect();
            p.push(wasm_encoder::ValType::I32);
            let r: Vec<wasm_encoder::ValType> = site
                .expected_results
                .iter()
                .map(|v| v.to_encoder())
                .collect();
            types.ty().function(p, r);
        }
        let self_type_idx = (ext_count + edge_count + ind_count) as u32;
        let self_p: Vec<wasm_encoder::ValType> =
            sig.params.iter().map(|v| v.to_encoder()).collect();
        let self_r: Vec<wasm_encoder::ValType> =
            sig.results.iter().map(|v| v.to_encoder()).collect();
        types.ty().function(self_p, self_r);
        module.section(&types);

        // 2. Import section
        let has_imports = ext_count > 0
            || edge_count > 0
            || ind_count > 0
            || self.shared_memory_spec.is_some()
            || !self.shared_globals_spec.is_empty();
        if has_imports {
            let mut imports = ImportSection::new();
            for (i, ext) in self.external_imports.iter().enumerate() {
                imports.import(&ext.module, &ext.name, EntityType::Function(i as u32));
            }
            for (slot_idx, _) in edges.iter().enumerate() {
                imports.import(
                    "aegis_edge",
                    &format!("e{}", slot_idx),
                    EntityType::Function((ext_count + slot_idx) as u32),
                );
            }
            for (ind_idx, _) in indirect_sites.iter().enumerate() {
                imports.import(
                    "aegis_indirect",
                    &format!("t{}", ind_idx),
                    EntityType::Function((ext_count + edge_count + ind_idx) as u32),
                );
            }
            if let Some(mem) = &self.shared_memory_spec {
                imports.import(
                    "aegis_env",
                    "memory",
                    EntityType::Memory(EncMemoryType {
                        minimum: mem.min_pages,
                        maximum: mem.max_pages,
                        memory64: false,
                        shared: false,
                        page_size_log2: None,
                    }),
                );
            }
            for g in &self.shared_globals_spec {
                imports.import(
                    "aegis_env",
                    &format!("g{}", g.index),
                    EntityType::Global(EncGlobalType {
                        val_type: g.val_type.to_encoder(),
                        mutable: g.mutable,
                        shared: false,
                    }),
                );
            }
            module.section(&imports);
        }

        // 3. Function section
        let mut funcs = FunctionSection::new();
        funcs.function(self_type_idx);
        module.section(&funcs);

        // 4. Export section
        let self_func_idx = (ext_count + edge_count + ind_count) as u32;
        let mut exports = ExportSection::new();
        exports.export("__aegis_entry", ExportKind::Func, self_func_idx);
        module.section(&exports);

        // 5. Code section (1 single function body)
        let raw_fn_bytes = Zeroizing::new(
            B64.decode(body_wasm_b64)
                .map_err(|e| AegisError::Wasm(format!("Invalid body wasm b64: {}", e)))?,
        );
        let mut code_payload = Zeroizing::new(Vec::with_capacity(1 + raw_fn_bytes.len()));
        code_payload.push(1u8);
        code_payload.extend_from_slice(&raw_fn_bytes);
        module.section(&RawSection {
            id: SectionId::Code as u8,
            data: &code_payload,
        });

        let finished_bytes = Zeroizing::new(module.finish());
        SecurePage::from_slice(&finished_bytes)
    }

    fn bind_wasi_and_env_imports(
        &self,
        linker: &mut Linker<StoreEnvState>,
        store: &impl wasmtime::AsContext<Data = StoreEnvState>,
    ) -> AegisResult<()> {
        if let Some(mem) = store.as_context().data().shared_memory {
            linker
                .define(store, "aegis_env", "memory", Extern::Memory(mem))
                .map_err(|e| AegisError::Runtime(format!("Failed to bind shared memory: {}", e)))?;
        }
        let shared_globals = store.as_context().data().shared_globals.clone();
        for (idx, g) in shared_globals.into_iter().enumerate() {
            linker
                .define(store, "aegis_env", &format!("g{}", idx), Extern::Global(g))
                .map_err(|e| AegisError::Runtime(format!("Failed to bind shared global: {}", e)))?;
        }

        // Bind WASI Preview 1 external host imports cleanly onto shared linear memory.
        for ext in &self.external_imports {
            let wt_params: Vec<WtValType> = ext.params.iter().map(to_wt_valtype).collect();
            let wt_results: Vec<WtValType> = ext.results.iter().map(to_wt_valtype).collect();
            let ft = FuncType::new(&self.engine, wt_params, wt_results);
            let mod_name = ext.module.clone();
            let fn_name = ext.name.clone();

            linker
                .func_new(
                    &ext.module,
                    &ext.name,
                    ft,
                    move |mut caller: Caller<'_, StoreEnvState>, params, results| {
                        handle_wasi_import(&mut caller, &mod_name, &fn_name, params, results)
                    },
                )
                .map_err(|e| {
                    AegisError::Runtime(format!(
                        "Failed to bind external import {}::{}: {}",
                        ext.module, ext.name, e
                    ))
                })?;
        }
        Ok(())
    }

    fn bind_edge_and_indirect_trampolines(
        self: &Arc<Self>,
        linker: &mut Linker<StoreEnvState>,
        resolved_edges: &[CallEdgePayload],
        indirect_sites: &[crate::bundle::IndirectCallSiteSpec],
    ) -> AegisResult<()> {
        for (slot_idx, edge) in resolved_edges.iter().enumerate() {
            let ctx_clone = Arc::clone(self);
            let dst_id = edge.dst_opaque_id.clone();
            let dst_locality = edge.dst_locality;
            let wt_params: Vec<WtValType> = edge.target_params.iter().map(to_wt_valtype).collect();
            let wt_results: Vec<WtValType> =
                edge.target_results.iter().map(to_wt_valtype).collect();
            let ft = FuncType::new(&self.engine, wt_params, wt_results);

            linker
                .func_new(
                    "aegis_edge",
                    &format!("e{}", slot_idx),
                    ft,
                    move |mut caller: Caller<'_, StoreEnvState>, params, results| {
                        let out = if dst_locality == ExecutionLocality::EnclaveOnly
                            || ctx_clone.is_enclave_only(&dst_id)
                        {
                            ctx_clone
                                .execute_crown_jewel_remote(&dst_id, params)
                                .map_err(|e| anyhow::anyhow!("{}", e))?
                        } else {
                            ctx_clone
                                .execute_function_on_store(caller.as_context_mut(), &dst_id, params)
                                .map_err(|e| anyhow::anyhow!("{}", e))?
                        };
                        for (dst, val) in results.iter_mut().zip(out.into_iter()) {
                            *dst = val;
                        }
                        Ok(())
                    },
                )
                .map_err(|e| {
                    AegisError::Runtime(format!("Failed to register edge trampoline: {}", e))
                })?;
        }

        // Shattered `call_indirect` table dispatch trampolines!
        for site in indirect_sites {
            let ctx_clone = Arc::clone(self);
            let table_index = site.table_index;
            let expected_params = site.expected_params.clone();
            let expected_results = site.expected_results.clone();

            let mut wt_params: Vec<WtValType> =
                expected_params.iter().map(to_wt_valtype).collect();
            wt_params.push(WtValType::I32); // table slot index
            let wt_results: Vec<WtValType> = expected_results.iter().map(to_wt_valtype).collect();
            let ft = FuncType::new(&self.engine, wt_params, wt_results);

            linker
                .func_new(
                    "aegis_indirect",
                    &format!("t{}", site.slot_idx),
                    ft,
                    move |mut caller: Caller<'_, StoreEnvState>, params, results| {
                        let slot_val = match params.last() {
                            Some(Val::I32(idx)) if *idx >= 0 => *idx as u32,
                            other => {
                                anyhow::bail!(
                                    "call_indirect out-of-bounds table index: {:?}",
                                    other
                                )
                            }
                        };
                        let call_args = &params[..params.len() - 1];
                        let tbl_edge_id = ctx_clone.bundle.table_edge_id(table_index, slot_val);
                        let edge = ctx_clone
                            .lease_and_decrypt_edge(&tbl_edge_id)
                            .map_err(|e| anyhow::anyhow!("{}", e))?;
                        ctx_clone.telemetry.lock().unwrap().indirect_table_dispatches += 1;

                        // Spec-compliant dynamic indirect call type verification!
                        if edge.target_params != expected_params
                            || edge.target_results != expected_results
                        {
                            anyhow::bail!(
                                "call_indirect signature mismatch at table {} slot {}: expected {:?}->{:?}, got {:?}->{:?}",
                                table_index,
                                slot_val,
                                expected_params,
                                expected_results,
                                edge.target_params,
                                edge.target_results
                            );
                        }

                        let out = if edge.dst_locality == ExecutionLocality::EnclaveOnly
                            || ctx_clone.is_enclave_only(&edge.dst_opaque_id)
                        {
                            ctx_clone
                                .execute_crown_jewel_remote(&edge.dst_opaque_id, call_args)
                                .map_err(|e| anyhow::anyhow!("{}", e))?
                        } else {
                            ctx_clone
                                .execute_function_on_store(
                                    caller.as_context_mut(),
                                    &edge.dst_opaque_id,
                                    call_args,
                                )
                                .map_err(|e| anyhow::anyhow!("{}", e))?
                        };

                        for (dst, val) in results.iter_mut().zip(out.into_iter()) {
                            *dst = val;
                        }
                        Ok(())
                    },
                )
                .map_err(|e| {
                    AegisError::Runtime(format!("Failed to register indirect trampoline: {}", e))
                })?;
        }

        Ok(())
    }

    fn execute_function_on_store(
        self: &Arc<Self>,
        mut store: impl AsContextMut<Data = StoreEnvState>,
        opaque_fn_id: &str,
        args: &[Val],
    ) -> AegisResult<Vec<Val>> {
        // Crown-Jewel Enclave-Only functions NEVER execute on the client.
        if self.is_enclave_only(opaque_fn_id) {
            return self.execute_crown_jewel_remote(opaque_fn_id, args);
        }

        // Check bounded short-TTL hot-loop frame cache if enabled.
        let cached = self.frame_cache.lock().unwrap().get_valid(opaque_fn_id);
        let (wasm_module, sig, indirect_sites, resolved_edges, lease_label, cache_hit) =
            if let Some((m, s, ind, edges)) = cached {
                self.telemetry.lock().unwrap().lease_cache_hits += 1;
                (m, s, ind, edges, "cached_ttl".to_string(), true)
            } else {
                let (body, sig, lease_id, expires_at, polymorph_seed) =
                    self.lease_and_decrypt_function(opaque_fn_id)?;

                let (effective_body_b64, effective_edge_slots) = if let Some(seed) = polymorph_seed
                {
                    let poly = polymorph_function_body(
                        &body,
                        &sig,
                        seed,
                        body.external_import_count,
                    )?;
                    {
                        let mut t = self.telemetry.lock().unwrap();
                        t.polymorphic_frames += 1;
                        t.constants_blinded += poly.constants_blinded;
                        t.chaff_ops_injected += poly.chaff_ops_injected;
                        t.unique_polymorphic_hashes
                            .push(poly.mutated_body_sha256.clone());
                    }
                    (poly.mutated_body_wasm_b64, poly.permuted_edge_slots)
                } else {
                    (body.rewritten_body_wasm_b64.clone(), body.edge_slots.clone())
                };

                let mut resolved_edges = Vec::with_capacity(effective_edge_slots.len());
                for edge_id in &effective_edge_slots {
                    resolved_edges.push(self.lease_and_decrypt_edge(edge_id)?);
                }

                let micro_wasm_page = self.assemble_single_function_micro_module(
                    &effective_body_b64,
                    &sig,
                    &resolved_edges,
                    &body.indirect_call_sites,
                )?;
                let mlocked = micro_wasm_page.is_mlocked();
                let alloc_bytes = micro_wasm_page.allocated_bytes();

                let wasm_module = WasmModule::new(&self.engine, micro_wasm_page.as_slice())
                    .map_err(|e| AegisError::Runtime(format!("Wasmtime JIT compile failed: {}", e)))?;
                drop(micro_wasm_page);

                if self.exec_opts.max_cached_frames > 0 {
                    self.frame_cache.lock().unwrap().insert(
                        opaque_fn_id.to_string(),
                        CachedMicroFrame {
                            wasm_module: wasm_module.clone(),
                            sig: sig.clone(),
                            body_indirect_sites: body.indirect_call_sites.clone(),
                            resolved_edges: resolved_edges.clone(),
                            expires_at,
                        },
                    );
                }

                info!(
                    "[JIT] Compiled {} (lease={}, mlocked={}, wiped_frame={}B)",
                    opaque_fn_id, lease_id, mlocked, alloc_bytes
                );

                (
                    wasm_module,
                    sig,
                    body.indirect_call_sites,
                    resolved_edges,
                    lease_id,
                    false,
                )
            };

        let mut linker: Linker<StoreEnvState> = Linker::new(&self.engine);
        self.bind_wasi_and_env_imports(&mut linker, &store)?;
        self.bind_edge_and_indirect_trampolines(&mut linker, &resolved_edges, &indirect_sites)?;

        let instance = linker
            .instantiate(&mut store, &wasm_module)
            .map_err(|e| AegisError::Runtime(format!("Wasmtime instantiate failed: {}", e)))?;

        let entry = instance
            .get_func(&mut store, "__aegis_entry")
            .ok_or_else(|| AegisError::Runtime("Missing __aegis_entry in micro-module".into()))?;

        let mut results: Vec<Val> = sig.results.iter().map(default_wt_val).collect();
        entry
            .call(&mut store, args, &mut results)
            .map_err(|e| AegisError::Runtime(format!("Wasm execution trap: {}", e)))?;

        let _ = instance;
        if !cache_hit {
            drop(wasm_module);
        }
        let _ = lease_label;
        Ok(results)
    }
}

/// Built-in WASI Preview 1 host handler operating on shared sandboxed linear memory.
fn handle_wasi_import(
    caller: &mut Caller<'_, StoreEnvState>,
    module: &str,
    name: &str,
    params: &[Val],
    results: &mut [Val],
) -> anyhow::Result<()> {
    if module != "wasi_snapshot_preview1" {
        anyhow::bail!("Unsupported external host import {}::{}", module, name);
    }

    match name {
        // fd_write(fd: i32, iovs: i32, iovs_len: i32, nwritten: i32) -> errno: i32
        "fd_write" => {
            let mem = caller
                .data()
                .shared_memory
                .ok_or_else(|| anyhow::anyhow!("WASI fd_write requires linear memory"))?;
            let _fd = params[0].unwrap_i32();
            let iovs_ptr = params[1].unwrap_i32() as usize;
            let iovs_len = params[2].unwrap_i32() as usize;
            let nwritten_ptr = params[3].unwrap_i32() as usize;

            let mut total_written: u32 = 0;
            let mut captured = Vec::new();
            {
                let data = mem.data(&*caller);
                for i in 0..iovs_len {
                    let entry = iovs_ptr + i * 8;
                    if entry + 8 > data.len() {
                        break;
                    }
                    let buf_ptr =
                        u32::from_le_bytes(data[entry..entry + 4].try_into().unwrap()) as usize;
                    let buf_len =
                        u32::from_le_bytes(data[entry + 4..entry + 8].try_into().unwrap()) as usize;
                    if buf_ptr + buf_len <= data.len() {
                        captured.extend_from_slice(&data[buf_ptr..buf_ptr + buf_len]);
                        total_written += buf_len as u32;
                    }
                }
            }
            caller.data_mut().wasi_stdout.extend_from_slice(&captured);
            mem.write(caller, nwritten_ptr, &total_written.to_le_bytes())?;
            results[0] = Val::I32(0); // ESUCCESS
            Ok(())
        }
        // clock_time_get(clock_id: i32, precision: i64, time_ptr: i32) -> errno: i32
        "clock_time_get" => {
            let mem = caller
                .data()
                .shared_memory
                .ok_or_else(|| anyhow::anyhow!("WASI clock_time_get requires linear memory"))?;
            let time_ptr = params[2].unwrap_i32() as usize;
            let nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0) as u64;
            mem.write(caller, time_ptr, &nanos.to_le_bytes())?;
            results[0] = Val::I32(0);
            Ok(())
        }
        // random_get(buf: i32, buf_len: i32) -> errno: i32
        "random_get" => {
            let mem = caller
                .data()
                .shared_memory
                .ok_or_else(|| anyhow::anyhow!("WASI random_get requires linear memory"))?;
            let buf_ptr = params[0].unwrap_i32() as usize;
            let buf_len = params[1].unwrap_i32() as usize;
            let mut rnd = vec![0u8; buf_len];
            OsRng.fill_bytes(&mut rnd);
            mem.write(caller, buf_ptr, &rnd)?;
            results[0] = Val::I32(0);
            Ok(())
        }
        "args_sizes_get" | "environ_sizes_get" => {
            let mem = caller
                .data()
                .shared_memory
                .ok_or_else(|| anyhow::anyhow!("WASI sizes_get requires linear memory"))?;
            let count_ptr = params[0].unwrap_i32() as usize;
            let buf_size_ptr = params[1].unwrap_i32() as usize;
            mem.write(&mut *caller, count_ptr, &0u32.to_le_bytes())?;
            mem.write(&mut *caller, buf_size_ptr, &0u32.to_le_bytes())?;
            results[0] = Val::I32(0);
            Ok(())
        }
        "args_get" | "environ_get" => {
            results[0] = Val::I32(0);
            Ok(())
        }
        "proc_exit" => {
            let code = params[0].unwrap_i32();
            if code == 0 {
                Ok(())
            } else {
                anyhow::bail!("WASI proc_exit({})", code)
            }
        }
        other => anyhow::bail!("Unsupported WASI function wasi_snapshot_preview1::{}", other),
    }
}

fn to_wt_valtype(vt: &WasmValType) -> WtValType {
    match vt {
        WasmValType::I32 => WtValType::I32,
        WasmValType::I64 => WtValType::I64,
        WasmValType::F32 => WtValType::F32,
        WasmValType::F64 => WtValType::F64,
        WasmValType::V128 => WtValType::V128,
        WasmValType::FuncRef => WtValType::FUNCREF,
        WasmValType::ExternRef => WtValType::EXTERNREF,
    }
}

fn default_wt_val(vt: &WasmValType) -> Val {
    match vt {
        WasmValType::I32 => Val::I32(0),
        WasmValType::I64 => Val::I64(0),
        WasmValType::F32 => Val::F32(0),
        WasmValType::F64 => Val::F64(0),
        _ => Val::I32(0),
    }
}

fn parse_cli_arg(raw: &str, expected: WasmValType) -> AegisResult<Val> {
    let trimmed = raw.trim();
    match expected {
        WasmValType::I32 => trimmed
            .parse::<i32>()
            .map(Val::I32)
            .map_err(|e| AegisError::Runtime(format!("Invalid i32 arg '{}': {}", trimmed, e))),
        WasmValType::I64 => trimmed
            .parse::<i64>()
            .map(Val::I64)
            .map_err(|e| AegisError::Runtime(format!("Invalid i64 arg '{}': {}", trimmed, e))),
        WasmValType::F32 => trimmed
            .parse::<f32>()
            .map(|f| Val::F32(f.to_bits()))
            .map_err(|e| AegisError::Runtime(format!("Invalid f32 arg '{}': {}", trimmed, e))),
        WasmValType::F64 => trimmed
            .parse::<f64>()
            .map(|f| Val::F64(f.to_bits()))
            .map_err(|e| AegisError::Runtime(format!("Invalid f64 arg '{}': {}", trimmed, e))),
        other => Err(AegisError::Runtime(format!(
            "Unsupported CLI argument type {:?}",
            other
        ))),
    }
}

fn format_wt_val(val: &Val) -> String {
    match val {
        Val::I32(v) => v.to_string(),
        Val::I64(v) => v.to_string(),
        Val::F32(bits) => format!("{}", f32::from_bits(*bits)),
        Val::F64(bits) => format!("{}", f64::from_bits(*bits)),
        other => format!("{:?}", other),
    }
}

/// Backward-compatible entry using default `RuntimeExecOptions` (TEE sealing + polymorphism enabled).
pub async fn run_protected_bundle(
    bundle_path: &Path,
    export_name: &str,
    raw_args: &[String],
    mtls_cfg: RuntimeMtlsConfig,
) -> AegisResult<ExecutionResult> {
    run_protected_bundle_with_options(
        bundle_path,
        export_name,
        raw_args,
        mtls_cfg,
        RuntimeExecOptions::default(),
    )
    .await
}

/// Executes an exported function from a protected `.aegis` bundle using TEE-sealed mTLS leases,
/// per-lease polymorphic bytecode mutation, Crown-Jewel remote enclave dispatch, `call_indirect`
/// table shattering, WASI Preview 1 host bridging, and immediate `SecurePage` memory wiping.
pub async fn run_protected_bundle_with_options(
    bundle_path: &Path,
    export_name: &str,
    raw_args: &[String],
    mtls_cfg: RuntimeMtlsConfig,
    exec_opts: RuntimeExecOptions,
) -> AegisResult<ExecutionResult> {
    let bundle = AegisBundle::load_from_path(bundle_path)?;
    let bundle_sha256 = AegisBundle::bundle_file_sha256(bundle_path)?;
    let ca_client = CaLeaseClient::new(&mtls_cfg)?;
    let tokio_handle = tokio::runtime::Handle::current();
    let export_owned = export_name.to_string();
    let args_owned = raw_args.to_vec();

    tokio::task::spawn_blocking(move || {
        let t_start = std::time::Instant::now();
        let (pages_before, bytes_before) = secure_memory_wipe_stats();

        let tee_session =
            EphemeralTeeSession::initialize_with_debugger_sim(exec_opts.simulate_debugger)?;
        let engine = WasmEngine::default();
        let init_ctx = Arc::new(SharedJitContext {
            bundle,
            bundle_sha256,
            ca_client,
            tee_session,
            exec_opts: exec_opts.clone(),
            tokio_handle,
            engine: engine.clone(),
            telemetry: Mutex::new(ExecutionTelemetry::default()),
            frame_cache: Mutex::new(BoundedFrameCache::new(0)),
            shared_memory_spec: None,
            shared_globals_spec: Vec::new(),
            external_imports: Vec::new(),
        });

        let manifest = init_ctx.lease_and_decrypt_manifest()?;

        let export_rec = manifest
            .exports
            .iter()
            .find(|e| e.name == export_owned)
            .ok_or_else(|| {
                let avail: Vec<&str> = manifest.exports.iter().map(|e| e.name.as_str()).collect();
                AegisError::Runtime(format!(
                    "Export '{}' not found in bundle (available exports: {:?})",
                    export_owned, avail
                ))
            })?
            .clone();

        let prev_telemetry = {
            let mut g = init_ctx.telemetry.lock().unwrap();
            std::mem::take(&mut *g)
        };
        let ctx = Arc::new(SharedJitContext {
            bundle: init_ctx.bundle.clone(),
            bundle_sha256: init_ctx.bundle_sha256.clone(),
            ca_client: CaLeaseClient::new(&mtls_cfg)?,
            tee_session: EphemeralTeeSession::initialize_with_debugger_sim(
                exec_opts.simulate_debugger,
            )?,
            exec_opts: exec_opts.clone(),
            tokio_handle: init_ctx.tokio_handle.clone(),
            engine: engine.clone(),
            telemetry: Mutex::new(prev_telemetry),
            frame_cache: Mutex::new(BoundedFrameCache::new(exec_opts.max_cached_frames)),
            shared_memory_spec: manifest.memory.clone(),
            shared_globals_spec: manifest.globals.clone(),
            external_imports: manifest.external_imports.clone(),
        });

        let mut store = Store::new(
            &engine,
            StoreEnvState {
                shared_memory: None,
                shared_globals: Vec::new(),
                wasi_stdout: Vec::new(),
            },
        );

        if let Some(mem_spec) = &manifest.memory {
            let mem_ty = MemoryType::new(
                mem_spec.min_pages as u32,
                mem_spec.max_pages.map(|m| m as u32),
            );
            let mem = Memory::new(&mut store, mem_ty)
                .map_err(|e| AegisError::Runtime(format!("Memory allocation failed: {}", e)))?;
            for seg in &mem_spec.data_segments {
                let data = Zeroizing::new(B64.decode(&seg.bytes_b64).map_err(|e| {
                    AegisError::Wasm(format!("Invalid data segment base64: {}", e))
                })?);
                mem.write(&mut store, seg.offset as usize, &data)
                    .map_err(|e| AegisError::Runtime(format!("Memory data write failed: {}", e)))?;
            }
            store.data_mut().shared_memory = Some(mem);
        }

        let mut init_globals = Vec::with_capacity(manifest.globals.len());
        for g in &manifest.globals {
            let mutability = if g.mutable {
                Mutability::Var
            } else {
                Mutability::Const
            };
            let init_val = match g.val_type {
                WasmValType::I32 => Val::I32(g.init_i32.unwrap_or(0)),
                WasmValType::I64 => Val::I64(g.init_i64.unwrap_or(0)),
                WasmValType::F32 => Val::F32(g.init_f32.unwrap_or(0.0).to_bits()),
                WasmValType::F64 => Val::F64(g.init_f64.unwrap_or(0.0).to_bits()),
                _ => Val::I32(0),
            };
            let wt_global = Global::new(
                &mut store,
                GlobalType::new(to_wt_valtype(&g.val_type), mutability),
                init_val,
            )
            .map_err(|e| AegisError::Runtime(format!("Global init failed: {}", e)))?;
            init_globals.push(wt_global);
        }
        store.data_mut().shared_globals = init_globals;

        // If the entrypoint itself is an EnclaveOnly Crown Jewel, lease only its Layer-3 sig to parse args,
        // then execute remotely on the CA enclave!
        let results = if ctx.is_enclave_only(&export_rec.opaque_fn_id) {
            let sig_entry = ctx
                .bundle
                .encrypted_signatures
                .iter()
                .find(|s| s.sig_id == export_rec.sig_id)
                .ok_or_else(|| AegisError::Runtime("Missing entry signature".into()))?;
            let sig_aad = ctx.bundle.aad_for("sig", &sig_entry.sig_id);
            let (attestation, tee_quote) = ctx.build_attestation_and_quote()?;
            let lease = ctx.tokio_handle.block_on(ctx.ca_client.request_lease(
                &LeaseRequest {
                    attestation,
                    tee_quote,
                    lease_kind: "edge".to_string(),
                    target_id: sig_entry.sig_id.clone(),
                    wrapped_dek: sig_entry.wrapped_dek.clone(),
                    aad_b64: B64.encode(&sig_aad),
                    signature_id: None,
                    signature_wrapped_dek: None,
                    signature_aad_b64: None,
                },
            ))?;
            let sig_dek = ctx.unwrap_lease_dek(&lease, &sig_aad)?;
            let sig_pt = aes_gcm_decrypt(&sig_dek, &sig_entry.ciphertext, &sig_aad)?;
            let entry_sig: FunctionSignaturePayload = serde_json::from_slice(&sig_pt)?;
            let mut wt_args = Vec::with_capacity(args_owned.len());
            for (raw, expected_ty) in args_owned.iter().zip(entry_sig.params.iter()) {
                wt_args.push(parse_cli_arg(raw, *expected_ty)?);
            }
            ctx.execute_crown_jewel_remote(&export_rec.opaque_fn_id, &wt_args)?
        } else {
            // Lease & decrypt entrypoint (applies polymorphism & TEE unsealing cleanly)
            let (entry_body, entry_sig, entry_lease_id, _exp, polymorph_seed) =
                ctx.lease_and_decrypt_function(&export_rec.opaque_fn_id)?;

            if args_owned.len() != entry_sig.params.len() {
                return Err(AegisError::Runtime(format!(
                    "Export '{}' expects {} argument(s) ({:?}), got {}",
                    export_owned,
                    entry_sig.params.len(),
                    entry_sig.params,
                    args_owned.len()
                )));
            }

            let mut wt_args = Vec::with_capacity(args_owned.len());
            for (raw, expected_ty) in args_owned.iter().zip(entry_sig.params.iter()) {
                wt_args.push(parse_cli_arg(raw, *expected_ty)?);
            }

            let (effective_body_b64, effective_edge_slots) = if let Some(seed) = polymorph_seed {
                let poly = polymorph_function_body(
                    &entry_body,
                    &entry_sig,
                    seed,
                    entry_body.external_import_count,
                )?;
                {
                    let mut t = ctx.telemetry.lock().unwrap();
                    t.polymorphic_frames += 1;
                    t.constants_blinded += poly.constants_blinded;
                    t.chaff_ops_injected += poly.chaff_ops_injected;
                    t.unique_polymorphic_hashes
                        .push(poly.mutated_body_sha256.clone());
                }
                (poly.mutated_body_wasm_b64, poly.permuted_edge_slots)
            } else {
                (
                    entry_body.rewritten_body_wasm_b64.clone(),
                    entry_body.edge_slots.clone(),
                )
            };

            let mut entry_edges = Vec::with_capacity(effective_edge_slots.len());
            for edge_id in &effective_edge_slots {
                entry_edges.push(ctx.lease_and_decrypt_edge(edge_id)?);
            }

            let micro_wasm_page = ctx.assemble_single_function_micro_module(
                &effective_body_b64,
                &entry_sig,
                &entry_edges,
                &entry_body.indirect_call_sites,
            )?;
            let mlocked = micro_wasm_page.is_mlocked();
            let alloc_bytes = micro_wasm_page.allocated_bytes();
            let entry_module = WasmModule::new(&engine, micro_wasm_page.as_slice())
                .map_err(|e| AegisError::Runtime(format!("Entry JIT compile failed: {}", e)))?;
            drop(micro_wasm_page);

            let mut linker: Linker<StoreEnvState> = Linker::new(&engine);
            ctx.bind_wasi_and_env_imports(&mut linker, &store)?;
            ctx.bind_edge_and_indirect_trampolines(
                &mut linker,
                &entry_edges,
                &entry_body.indirect_call_sites,
            )?;

            let instance = linker
                .instantiate(&mut store, &entry_module)
                .map_err(|e| AegisError::Runtime(format!("Entry instantiate failed: {}", e)))?;
            let entry_func = instance
                .get_func(&mut store, "__aegis_entry")
                .ok_or_else(|| AegisError::Runtime("Missing __aegis_entry".into()))?;
            let mut results: Vec<Val> = entry_sig.results.iter().map(default_wt_val).collect();
            entry_func
                .call(&mut store, &wt_args, &mut results)
                .map_err(|e| AegisError::Runtime(format!("Entry execution trap: {}", e)))?;

            info!(
                "[JIT] Executed entrypoint '{}' -> {} (lease={}, mlocked={}, wiped_frame={}B)",
                export_owned, export_rec.opaque_fn_id, entry_lease_id, mlocked, alloc_bytes
            );

            let _ = instance;
            drop(entry_module);
            results
        };

        let wasi_stdout = String::from_utf8_lossy(&store.data().wasi_stdout).to_string();

        // Wipe bounded hot-loop frame cache and zeroize shared linear memory before teardown.
        ctx.frame_cache.lock().unwrap().wipe_all();
        if let Some(mem) = store.data().shared_memory {
            mem.data_mut(&mut store).zeroize();
        }
        drop(store);

        let (pages_after, bytes_after) = secure_memory_wipe_stats();
        let exec_duration_ms = t_start.elapsed().as_secs_f64() * 1000.0;
        let t = ctx.telemetry.lock().unwrap();
        Ok(ExecutionResult {
            export_name: export_owned,
            return_values: results.iter().map(format_wt_val).collect(),
            functions_leased: t.functions_leased,
            edges_leased: t.edges_leased,
            indirect_table_dispatches: t.indirect_table_dispatches,
            crown_jewel_enclave_calls: t.crown_jewel_enclave_calls,
            enclave_fuel_consumed: t.enclave_fuel_consumed,
            tee_sealed_leases: t.tee_sealed_leases,
            polymorphic_frames: t.polymorphic_frames,
            constants_blinded: t.constants_blinded,
            chaff_ops_injected: t.chaff_ops_injected,
            unique_polymorphic_hashes: t.unique_polymorphic_hashes.clone(),
            lease_cache_hits: t.lease_cache_hits,
            lease_ids: t.lease_ids.clone(),
            wasi_stdout,
            exec_duration_ms,
            secure_pages_wiped: pages_after.saturating_sub(pages_before),
            secure_bytes_wiped: bytes_after.saturating_sub(bytes_before),
        })
    })
    .await
    .map_err(|e| AegisError::Runtime(format!("JIT task join error: {}", e)))?
}

/// Verifies a `.aegis` bundle's offline zero-local-secrets property.
pub fn inspect_bundle_zero_secrets(bundle_path: &Path) -> AegisResult<HashMap<String, String>> {
    let raw = std::fs::read_to_string(bundle_path)?;
    let bundle = AegisBundle::load_from_path(bundle_path)?;
    let cj_stubs = bundle
        .encrypted_functions
        .iter()
        .filter(|f| f.execution_locality == ExecutionLocality::EnclaveOnly && f.ciphertext.is_none())
        .count();
    let mut info = HashMap::new();
    info.insert("bundle_id".into(), bundle.bundle_id.clone());
    info.insert("source_language".into(), bundle.source_language.clone());
    info.insert("functions".into(), bundle.encrypted_functions.len().to_string());
    info.insert("crown_jewel_zero_byte_stubs".into(), cj_stubs.to_string());
    info.insert("edges".into(), bundle.encrypted_edges.len().to_string());
    info.insert("signatures".into(), bundle.encrypted_signatures.len().to_string());
    info.insert(
        "ca_cert_fingerprint".into(),
        bundle.ca_cert_fingerprint_sha256.clone(),
    );
    info.insert(
        "ciphertext_layers_sha256".into(),
        bundle.ciphertext_layers_sha256(),
    );
    info.insert(
        "contains_plaintext_wasm_magic".into(),
        raw.contains("\\u0000asm").to_string(),
    );
    Ok(info)
}
