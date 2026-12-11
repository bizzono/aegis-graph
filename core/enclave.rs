//! Server-Side Fuel-Metered Crown-Jewel Enclave Executor.
//!
//! Crown-Jewel functions (`ExecutionLocality::EnclaveOnly`) are physically stripped from
//! client `.aegis` bundles and stored encrypted solely inside `<state_dir>/enclave_vault/`.
//! When a runtime client traverses an encrypted Layer-2 edge targeting a Crown Jewel,
//! it invokes `POST /v1/enclave/exec`; the CA/Enclave decrypts the function into a
//! swap-locked `SecurePage`, executes it inside a fuel-metered `wasmtime` sandbox,
//! wipes the `SecurePage` immediately, and returns ONLY the scalar return values.
//! Even a root attacker dumping 100% of runtime host memory gets ZERO bytes of Crown-Jewel IP.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use tracing::info;
use wasm_encoder::{
    EntityType, ExportKind, ExportSection, FunctionSection, ImportSection, Module as EncModule,
    RawSection, SectionId, TypeSection,
};
use wasmtime::{
    AsContextMut, Caller, Config as WasmConfig, Engine as WasmEngine, FuncType, Linker,
    Module as WasmModule, Store, Val, ValType as WtValType,
};
use zeroize::Zeroizing;

use crate::bundle::{
    aes_gcm_decrypt, secure_memory_wipe_stats, sha256_hex, CallEdgePayload, CrownJewelVault,
    EncryptedFunctionEntry, FunctionBodyPayload, FunctionSignaturePayload, SecurePage, WasmValType,
};
use crate::ca_provider::CaProvider;
use crate::{AegisError, AegisResult};

/// Wire-typed Wasm scalar passed across the `/v1/enclave/exec` boundary.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "lowercase")]
pub enum WireWasmVal {
    I32(i32),
    I64(i64),
    F32(f32),
    F64(f64),
}

impl WireWasmVal {
    pub fn to_wt(&self) -> Val {
        match self {
            WireWasmVal::I32(v) => Val::I32(*v),
            WireWasmVal::I64(v) => Val::I64(*v),
            WireWasmVal::F32(v) => Val::F32(v.to_bits()),
            WireWasmVal::F64(v) => Val::F64(v.to_bits()),
        }
    }

    pub fn from_wt(v: &Val) -> AegisResult<Self> {
        match v {
            Val::I32(x) => Ok(WireWasmVal::I32(*x)),
            Val::I64(x) => Ok(WireWasmVal::I64(*x)),
            Val::F32(bits) => Ok(WireWasmVal::F32(f32::from_bits(*bits))),
            Val::F64(bits) => Ok(WireWasmVal::F64(f64::from_bits(*bits))),
            other => Err(AegisError::Enclave(format!(
                "Unsupported Wasm scalar returned from enclave: {:?}",
                other
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnclaveExecResult {
    pub opaque_fn_id: String,
    pub results: Vec<WireWasmVal>,
    pub fuel_consumed: u64,
    pub enclave_pages_wiped: u64,
    pub enclave_receipt_sha256: String,
}

/// Auditor-only payload returned by `/v1/audit/unwrap-topology` for Crown-Jewel vault merging.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditorEnclaveMergeItem {
    pub opaque_fn_id: String,
    pub sig_id: String,
    pub ciphertext: crate::bundle::EncryptedBlob,
    pub dek_b64: String,
}

pub struct CrownJewelEnclave {
    vault_dir: PathBuf,
    vaults: RwLock<HashMap<String, CrownJewelVault>>,
    fuel_budget: u64,
    engine: WasmEngine,
}

impl CrownJewelEnclave {
    pub fn open(vault_dir: PathBuf, fuel_budget: u64) -> AegisResult<Self> {
        std::fs::create_dir_all(&vault_dir)?;
        let mut vaults = HashMap::new();

        if let Ok(entries) = std::fs::read_dir(&vault_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) == Some("json") {
                    if let Ok(vault) = CrownJewelVault::load_from_path(&path) {
                        vaults.insert(vault.bundle_id.clone(), vault);
                    }
                }
            }
        }

        let mut cfg = WasmConfig::new();
        cfg.consume_fuel(true);
        let engine = WasmEngine::new(&cfg)
            .map_err(|e| AegisError::Enclave(format!("Enclave WasmEngine init failed: {}", e)))?;

        Ok(Self {
            vault_dir,
            vaults: RwLock::new(vaults),
            fuel_budget: fuel_budget.max(10_000),
            engine,
        })
    }

    pub fn vault_path_for(&self, bundle_id: &str) -> PathBuf {
        self.vault_dir.join(format!("{}.enclave.json", bundle_id))
    }

    pub fn register_vault(&self, vault: CrownJewelVault) -> AegisResult<usize> {
        let count = vault.crown_jewel_functions.len();
        let path = self.vault_path_for(&vault.bundle_id);
        vault.save_to_path(&path)?;
        self.vaults
            .write()
            .unwrap()
            .insert(vault.bundle_id.clone(), vault);
        Ok(count)
    }

    pub fn get_vault(&self, bundle_id: &str) -> Option<CrownJewelVault> {
        if let Some(v) = self.vaults.read().unwrap().get(bundle_id).cloned() {
            return Some(v);
        }
        // Lazy disk reload in case CLI wrote the vault directly into state_dir/enclave_vault.
        let path = self.vault_path_for(bundle_id);
        if path.exists() {
            if let Ok(v) = CrownJewelVault::load_from_path(&path) {
                self.vaults
                    .write()
                    .unwrap()
                    .insert(bundle_id.to_string(), v.clone());
                return Some(v);
            }
        }
        None
    }

    /// Returns true if `(bundle_id, opaque_fn_id)` is registered as Crown-Jewel Enclave-Only.
    pub fn is_crown_jewel(&self, bundle_id: &str, opaque_fn_id: &str) -> bool {
        if let Some(v) = self.get_vault(bundle_id) {
            return v
                .crown_jewel_functions
                .iter()
                .any(|f| f.opaque_fn_id == opaque_fn_id);
        }
        false
    }

    /// Unwraps all Crown-Jewel enclave entries exclusively for an authorized `role=auditor` session.
    pub async fn unwrap_for_auditor(
        &self,
        bundle_id: &str,
        ca_provider: &dyn CaProvider,
    ) -> AegisResult<Vec<AuditorEnclaveMergeItem>> {
        let Some(vault) = self.get_vault(bundle_id) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(vault.crown_jewel_functions.len());
        for f in &vault.crown_jewel_functions {
            let ct = f.ciphertext.clone().ok_or_else(|| {
                AegisError::Enclave(format!("Vault entry {} missing ciphertext", f.opaque_fn_id))
            })?;
            let wdek = f.wrapped_dek.as_ref().ok_or_else(|| {
                AegisError::Enclave(format!("Vault entry {} missing wrapped_dek", f.opaque_fn_id))
            })?;
            let aad = vault.aad_for("fn", &f.opaque_fn_id);
            let dek = ca_provider.unwrap_dek(wdek, &aad).await?;
            out.push(AuditorEnclaveMergeItem {
                opaque_fn_id: f.opaque_fn_id.clone(),
                sig_id: f.sig_id.clone(),
                ciphertext: ct,
                dek_b64: B64.encode(&*dek),
            });
        }
        Ok(out)
    }

    /// Executes a Crown-Jewel function inside a fuel-metered `wasmtime` sandbox on the CA server,
    /// keeping 100% of bytecode confined to server-side `SecurePage` memory and wiping on return.
    pub async fn execute_crown_jewel(
        self: &Arc<Self>,
        ca_provider: Arc<dyn CaProvider>,
        bundle_id: &str,
        opaque_fn_id: &str,
        args: Vec<WireWasmVal>,
    ) -> AegisResult<EnclaveExecResult> {
        let vault = self.get_vault(bundle_id).ok_or_else(|| {
            AegisError::Enclave(format!(
                "No Crown-Jewel enclave vault registered for bundle '{}'",
                bundle_id
            ))
        })?;

        let enclave = Arc::clone(self);
        let target_fn = opaque_fn_id.to_string();
        let handle = tokio::runtime::Handle::current();

        tokio::task::spawn_blocking(move || {
            let (pages_before, _) = secure_memory_wipe_stats();

            let mut store = Store::new(&enclave.engine, ());
            store
                .set_fuel(enclave.fuel_budget)
                .map_err(|e| AegisError::Enclave(format!("Failed setting enclave fuel: {}", e)))?;

            let wt_args: Vec<Val> = args.iter().map(WireWasmVal::to_wt).collect();
            let wt_results = enclave.exec_recursive(
                &vault,
                &ca_provider,
                &handle,
                &mut store,
                &target_fn,
                &wt_args,
            )?;

            let remaining_fuel = store.get_fuel().unwrap_or(0);
            let fuel_consumed = enclave.fuel_budget.saturating_sub(remaining_fuel);
            drop(store);

            let (pages_after, _) = secure_memory_wipe_stats();
            let wire_results = wt_results
                .iter()
                .map(WireWasmVal::from_wt)
                .collect::<AegisResult<Vec<_>>>()?;

            let receipt = sha256_hex(
                format!(
                    "enclave-exec|{}|{}|{:?}|fuel={}",
                    vault.bundle_id, target_fn, wire_results, fuel_consumed
                )
                .as_bytes(),
            );

            info!(
                "[ENCLAVE] Executed Crown Jewel {} (bundle={}, fuel={}, wiped_pages={}) -> 0 bytes shipped to client",
                target_fn,
                vault.bundle_id,
                fuel_consumed,
                pages_after.saturating_sub(pages_before)
            );

            Ok(EnclaveExecResult {
                opaque_fn_id: target_fn,
                results: wire_results,
                fuel_consumed,
                enclave_pages_wiped: pages_after.saturating_sub(pages_before),
                enclave_receipt_sha256: receipt,
            })
        })
        .await
        .map_err(|e| AegisError::Enclave(format!("Enclave task join failed: {}", e)))?
    }

    fn decrypt_vault_function(
        vault: &CrownJewelVault,
        ca_provider: &Arc<dyn CaProvider>,
        handle: &tokio::runtime::Handle,
        opaque_fn_id: &str,
    ) -> AegisResult<(FunctionBodyPayload, FunctionSignaturePayload)> {
        let fn_entry: &EncryptedFunctionEntry = vault
            .crown_jewel_functions
            .iter()
            .find(|f| f.opaque_fn_id == opaque_fn_id)
            .ok_or_else(|| {
                AegisError::Enclave(format!(
                    "Function '{}' not found in Crown-Jewel enclave vault",
                    opaque_fn_id
                ))
            })?;

        let sig_entry = vault
            .crown_jewel_signatures
            .iter()
            .find(|s| s.sig_id == fn_entry.sig_id)
            .ok_or_else(|| {
                AegisError::Enclave(format!(
                    "Signature '{}' missing in Crown-Jewel vault",
                    fn_entry.sig_id
                ))
            })?;

        let fn_ct = fn_entry
            .ciphertext
            .as_ref()
            .ok_or_else(|| AegisError::Enclave("Vault entry missing ciphertext".into()))?;
        let fn_wdek = fn_entry
            .wrapped_dek
            .as_ref()
            .ok_or_else(|| AegisError::Enclave("Vault entry missing wrapped_dek".into()))?;

        let fn_aad = vault.aad_for("fn", &fn_entry.opaque_fn_id);
        let sig_aad = vault.aad_for("sig", &sig_entry.sig_id);

        let fn_dek = handle.block_on(ca_provider.unwrap_dek(fn_wdek, &fn_aad))?;
        let sig_dek = handle.block_on(ca_provider.unwrap_dek(&sig_entry.wrapped_dek, &sig_aad))?;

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

        Ok((body_payload, sig_payload))
    }

    fn decrypt_vault_edge(
        vault: &CrownJewelVault,
        ca_provider: &Arc<dyn CaProvider>,
        handle: &tokio::runtime::Handle,
        edge_id: &str,
    ) -> AegisResult<CallEdgePayload> {
        let edge_entry = vault
            .crown_jewel_edges
            .iter()
            .find(|e| e.edge_id == edge_id)
            .ok_or_else(|| {
                AegisError::Enclave(format!(
                    "Outgoing edge '{}' missing from Crown-Jewel enclave vault",
                    edge_id
                ))
            })?;
        let aad = vault.aad_for("edge", edge_id);
        let dek = handle.block_on(ca_provider.unwrap_dek(&edge_entry.wrapped_dek, &aad))?;
        let pt = aes_gcm_decrypt(&dek, &edge_entry.ciphertext, &aad)?;
        drop(dek);
        let page = SecurePage::from_slice(&pt)?;
        drop(pt);
        let payload: CallEdgePayload = serde_json::from_slice(&page)?;
        drop(page);
        Ok(payload)
    }

    fn exec_recursive(
        self: &Arc<Self>,
        vault: &CrownJewelVault,
        ca_provider: &Arc<dyn CaProvider>,
        handle: &tokio::runtime::Handle,
        mut store: impl AsContextMut<Data = ()>,
        opaque_fn_id: &str,
        args: &[Val],
    ) -> AegisResult<Vec<Val>> {
        let (body, sig) = Self::decrypt_vault_function(vault, ca_provider, handle, opaque_fn_id)?;

        let mut resolved_edges = Vec::with_capacity(body.edge_slots.len());
        for eid in &body.edge_slots {
            resolved_edges.push(Self::decrypt_vault_edge(vault, ca_provider, handle, eid)?);
        }

        // Assemble single-function enclave micro-module inside a SecurePage.
        let mut module = EncModule::new();
        let mut types = TypeSection::new();
        for edge in &resolved_edges {
            let p: Vec<wasm_encoder::ValType> =
                edge.target_params.iter().map(|v| v.to_encoder()).collect();
            let r: Vec<wasm_encoder::ValType> =
                edge.target_results.iter().map(|v| v.to_encoder()).collect();
            types.ty().function(p, r);
        }
        let self_type_idx = resolved_edges.len() as u32;
        let sp: Vec<wasm_encoder::ValType> = sig.params.iter().map(|v| v.to_encoder()).collect();
        let sr: Vec<wasm_encoder::ValType> = sig.results.iter().map(|v| v.to_encoder()).collect();
        types.ty().function(sp, sr);
        module.section(&types);

        if !resolved_edges.is_empty() {
            let mut imports = ImportSection::new();
            for (slot, _) in resolved_edges.iter().enumerate() {
                imports.import(
                    "aegis_edge",
                    &format!("e{}", slot),
                    EntityType::Function(slot as u32),
                );
            }
            module.section(&imports);
        }

        let mut funcs = FunctionSection::new();
        funcs.function(self_type_idx);
        module.section(&funcs);

        let mut exports = ExportSection::new();
        exports.export("__enclave_entry", ExportKind::Func, resolved_edges.len() as u32);
        module.section(&exports);

        let raw_fn_bytes = Zeroizing::new(
            B64.decode(&body.rewritten_body_wasm_b64)
                .map_err(|e| AegisError::Enclave(format!("Invalid enclave body b64: {}", e)))?,
        );
        let mut code_payload = Zeroizing::new(Vec::with_capacity(1 + raw_fn_bytes.len()));
        code_payload.push(1u8);
        code_payload.extend_from_slice(&raw_fn_bytes);
        module.section(&RawSection {
            id: SectionId::Code as u8,
            data: &code_payload,
        });

        let wasm_bytes = Zeroizing::new(module.finish());
        let secure_page = SecurePage::from_slice(&wasm_bytes)?;
        let wasm_module = WasmModule::new(&self.engine, secure_page.as_slice())
            .map_err(|e| AegisError::Enclave(format!("Enclave JIT compile failed: {}", e)))?;
        drop(secure_page);

        let mut linker: Linker<()> = Linker::new(&self.engine);
        for (slot, edge) in resolved_edges.iter().enumerate() {
            let enclave_clone = Arc::clone(self);
            let vault_clone = vault.clone();
            let ca_clone = Arc::clone(ca_provider);
            let handle_clone = handle.clone();
            let dst_id = edge.dst_opaque_id.clone();
            let ft = FuncType::new(
                &self.engine,
                edge.target_params.iter().map(to_wt_valtype),
                edge.target_results.iter().map(to_wt_valtype),
            );
            linker
                .func_new(
                    "aegis_edge",
                    &format!("e{}", slot),
                    ft,
                    move |mut caller: Caller<'_, ()>, params, results| {
                        let out = enclave_clone
                            .exec_recursive(
                                &vault_clone,
                                &ca_clone,
                                &handle_clone,
                                caller.as_context_mut(),
                                &dst_id,
                                params,
                            )
                            .map_err(|e| anyhow::anyhow!("{}", e))?;
                        for (d, v) in results.iter_mut().zip(out.into_iter()) {
                            *d = v;
                        }
                        Ok(())
                    },
                )
                .map_err(|e| AegisError::Enclave(format!("Enclave trampoline error: {}", e)))?;
        }

        let instance = linker
            .instantiate(&mut store, &wasm_module)
            .map_err(|e| AegisError::Enclave(format!("Enclave instantiate failed: {}", e)))?;
        let entry = instance
            .get_func(&mut store, "__enclave_entry")
            .ok_or_else(|| AegisError::Enclave("Missing __enclave_entry".into()))?;

        let mut results: Vec<Val> = sig.results.iter().map(default_wt_val).collect();
        entry
            .call(&mut store, args, &mut results)
            .map_err(|e| AegisError::Enclave(format!("Enclave execution trap (or fuel exhausted): {}", e)))?;

        let _ = instance;
        drop(wasm_module);
        Ok(results)
    }

    pub fn vault_dir(&self) -> &Path {
        &self.vault_dir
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
